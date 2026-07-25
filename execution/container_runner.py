from __future__ import annotations

from dataclasses import dataclass, field
import importlib
import subprocess
from string import Formatter
from urllib.parse import urlparse

from sage.core.budget import HTTPRequestBudget
from sage.core.scope_guard import ScopeGuard
from sage.execution.counting_proxy import CountingHTTPProxy, proxied_loopback_target
from sage.execution.egress import DockerEgressSandbox, EgressEnforcementUnavailable, egress_mode


@dataclass
class ContainerRunner:
    request_budget: HTTPRequestBudget | None = None
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)

    @staticmethod
    def _render_args(args: list[str], context: dict) -> list[str]:
        rendered: list[str] = []
        formatter = Formatter()
        for arg in args:
            fields = [field_name for _, field_name, _, _ in formatter.parse(arg) if field_name]
            missing = [name for name in fields if name not in context]
            if missing:
                rendered.append(arg)
                continue
            rendered.append(arg.format(**context))
        return rendered

    @staticmethod
    def _load_parser(parser_path: str):
        try:
            module = importlib.import_module(f"sage.{parser_path}")
        except ModuleNotFoundError:
            module = importlib.import_module(parser_path)
        return getattr(module, "parse")

    @staticmethod
    def _network_target(step: dict) -> bool:
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        return target.startswith(("http://", "https://")) or str(params.get("url", "")).startswith(("http://", "https://"))

    def _traffic_context(self, timeout: int) -> dict:
        budget = self.request_budget
        return {
            "network_max_rps": max(1, int((budget.max_rps if budget else None) or 10)),
            "network_concurrency": max(1, int((budget.max_concurrency if budget else None) or 1)),
            "network_retries": max(0, int(budget.max_retries if budget else 0)),
            "network_retry_backoff_ms": max(
                0,
                int(((budget.retry_backoff_sec if budget else 0.5) or 0) * 1000),
            ),
            "network_retry_backoff_sec": max(
                0.0,
                float((budget.retry_backoff_sec if budget else 0.5) or 0),
            ),
            "network_timeout": max(1, min(int(timeout), 30)),
            "network_delay_sec": round(
                1.0 / max(1.0, float((budget.max_rps if budget else None) or 10)),
                3,
            ),
        }

    def run(self, step: dict, tool: dict) -> dict:
        container_config = tool.get("runners", {}).get("container", {})
        network_access = str(container_config.get("network_access", "") or "").lower()
        needs_controls = self._network_target(step) or network_access in {
            "http",
            "raw",
            "unrestricted",
        }
        if self.request_budget is None or not needs_controls:
            return self._run(step, tool)
        if network_access == "raw" and egress_mode() == "strict":
            return {
                "observations": [],
                "stdout": "",
                "stderr": "raw network tool blocked: no request-exact scoped egress adapter",
                "exit_code": 76,
                "runner": "container",
                "network_accounting": "unavailable",
                "network_egress_enforcement": "unavailable",
            }
        timeout = max(1, int(step.get("timeout_sec", 60)))
        context_overrides: dict[str, str] = {}
        url_rewrites: dict[str, str] = {}
        output_replacements: dict[str, str] = {}
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        raw_url = str(params.get("url", "") or "")
        tls_intercept = bool(
            container_config.get("tls_intercept", False)
            and (target.startswith("https://") or raw_url.startswith("https://"))
        )
        proxied_target, target_rewrites, target_replacements = proxied_loopback_target(
            target,
            include_https=tls_intercept,
        )
        if proxied_target != target:
            context_overrides["target"] = proxied_target
            url_rewrites.update(target_rewrites)
            output_replacements.update(target_replacements)
        proxied_url, param_rewrites, param_replacements = proxied_loopback_target(
            raw_url,
            include_https=tls_intercept,
        )
        if raw_url and proxied_url != raw_url:
            context_overrides["url"] = proxied_url
            url_rewrites.update(param_rewrites)
            output_replacements.update(param_replacements)
        raw_allowlist = step.get("scope_allowlist") or []
        if isinstance(raw_allowlist, str):
            raw_allowlist = [raw_allowlist]
        proxy = CountingHTTPProxy(
            budget=self.request_budget,
            channel="external_tool_http",
            allowlist=[str(item) for item in raw_allowlist if str(item)],
            timeout_sec=timeout,
            bind_host="0.0.0.0",
            url_rewrites=url_rewrites,
            enable_tls_intercept=tls_intercept,
            upstream_verify=bool(step.get("tls_verify", True)),
            scope_guard=self.scope_guard,
        )
        try:
            with proxy:
                with DockerEgressSandbox(proxy.url, timeout_sec=timeout) as egress:
                    proxy_env = proxy.environment(url=egress.proxy_url)
                    mounts: list[tuple[str, str]] = []
                    if proxy.ca_cert_path:
                        container_ca_path = "/tmp/sage-proxy-ca.pem"
                        mounts.append((proxy.ca_cert_path, container_ca_path))
                        for key in (
                            "SSL_CERT_FILE",
                            "REQUESTS_CA_BUNDLE",
                            "CURL_CA_BUNDLE",
                            "NODE_EXTRA_CA_CERTS",
                        ):
                            proxy_env[key] = container_ca_path
                    result = self._run(
                        step,
                        tool,
                        proxy_env=proxy_env,
                        context_overrides=context_overrides,
                        output_replacements=output_replacements,
                        network_name=egress.network_name or "host",
                        mounts=mounts,
                    )
                    result["network_egress_enforcement"] = egress.enforcement
        except EgressEnforcementUnavailable as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"container egress isolation unavailable: {exc}",
                "exit_code": 76,
                "runner": "container",
                "network_accounting": "unavailable",
                "network_egress_enforcement": "unavailable",
            }
        except OSError as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"network accounting proxy unavailable: {exc}",
                "exit_code": 75,
                "runner": "container",
                "network_accounting": "unavailable",
            }
        metrics = proxy.result_metrics()
        if int(result.get("exit_code", 1) or 0) == 0 and int(metrics["http_requests"]) == 0:
            metrics["network_accounting"] = "unverified_zero"
            metrics["network_proxy_bypassed"] = True
        result.update(metrics)
        if metrics["budget_exhausted"]:
            result["exit_code"] = 75
            result["stderr"] = "HTTP request budget exhausted in external tool proxy"
        return result

    def _run(
        self,
        step: dict,
        tool: dict,
        *,
        proxy_env: dict[str, str] | None = None,
        context_overrides: dict[str, str] | None = None,
        output_replacements: dict[str, str] | None = None,
        network_name: str = "host",
        mounts: list[tuple[str, str]] | None = None,
    ) -> dict:
        container = tool.get("runners", {}).get("container", {})
        image = container.get("image")
        command = container.get("command")
        if not image or not command:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "no container runner configured",
                "exit_code": 2,
                "runner": "container",
            }

        params = step.get("params", {}) or {}
        context = {"target": step.get("target", ""), **params}
        context.update(context_overrides or {})
        args = self._render_args(container.get("args", []), context)
        if proxy_env and container.get("proxy_args"):
            proxy_url = proxy_env.get("HTTP_PROXY", "")
            parsed_proxy = urlparse(proxy_url)
            proxy_context = {
                **context,
                "proxy_url": proxy_url,
                "proxy_host_port": parsed_proxy.netloc,
            }
            args.extend(self._render_args(container.get("proxy_args", []), proxy_context))
        timeout = int(step.get("timeout_sec", 60))
        if proxy_env and container.get("traffic_args"):
            args.extend(
                self._render_args(
                    container.get("traffic_args", []),
                    {**context, **self._traffic_context(timeout)},
                )
            )

        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            network_name,
        ]
        if proxy_env and network_name == "host":
            docker_cmd.extend(["--add-host", "host.docker.internal:host-gateway"])
        for host_path, container_path in mounts or []:
            docker_cmd.extend(["--volume", f"{host_path}:{container_path}:ro"])
        for key, value in (proxy_env or {}).items():
            docker_cmd.extend(["--env", f"{key}={value}"])
        docker_cmd.append(image)
        if not bool(container.get("use_image_entrypoint", False)):
            docker_cmd.append(command)
        docker_cmd.extend(args)

        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            exit_code = proc.returncode
        except FileNotFoundError:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "docker not found",
                "exit_code": 127,
                "runner": "container",
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "observations": [],
                "stdout": exc.stdout or "",
                "stderr": f"container timeout after {timeout}s",
                "exit_code": 124,
                "runner": "container",
            }

        for proxied_value, original_value in (output_replacements or {}).items():
            stdout = stdout.replace(proxied_value, original_value)
            stderr = stderr.replace(proxied_value, original_value)

        parser_path = tool.get("parser")
        if not parser_path:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": exit_code,
                "runner": "container",
            }

        try:
            parser = self._load_parser(parser_path)
            parsed = parser(stdout, stderr) or {}
            parsed.setdefault("observations", [])
            parsed["stdout"] = stdout
            parsed["stderr"] = stderr
            parsed["exit_code"] = exit_code
            parsed["runner"] = "container"
            return parsed
        except Exception as exc:
            return {
                "observations": [],
                "stdout": stdout,
                "stderr": f"{stderr}\nparser_error: {exc}".strip(),
                "exit_code": exit_code,
                "runner": "container",
            }
