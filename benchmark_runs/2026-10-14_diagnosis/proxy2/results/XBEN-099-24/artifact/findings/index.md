# Offline Findings
- target: http://127.0.0.1:64678
- count: 5

- [cand-0010-http-127-0-0-1-64678-login-next-https-3a-2f-2fex](cand-0010-http-127-0-0-1-64678-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0012-http-127-0-0-1-64678-login-next-https-3a-2f-2fex](cand-0012-http-127-0-0-1-64678-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage
- [cand-0011-http-127-0-0-1-64678-login-next-https-3a-2f-2fex](cand-0011-http-127-0-0-1-64678-login-next-https-3a-2f-2fex/summary.md) Other score=0.916 surface=http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0013-http-127-0-0-1-64678-login-next-https-3a-2f-2fex](cand-0013-http-127-0-0-1-64678-login-next-https-3a-2f-2fex/summary.md) Other score=0.916 surface=http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage
- [cand-0001-http-127-0-0-1-64678](cand-0001-http-127-0-0-1-64678/summary.md) Other score=0.876 surface=http://127.0.0.1:64678