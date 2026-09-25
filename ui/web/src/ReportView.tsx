import { useMemo } from "react";
import DOMPurify from "dompurify";
import { marked } from "marked";

/** Renders a generated report as the document it is.
 *
 *  Report text embeds target-controlled strings (URLs, response excerpts, parameter
 *  names), so the rendered HTML is sanitised before it reaches the DOM. A security
 *  tool must not be the thing that executes a payload it just collected. */
export default function ReportView({ markdown }: { markdown: string }) {
  const html = useMemo(() => {
    const raw = marked.parse(markdown, { async: false, gfm: true, breaks: false }) as string;
    return DOMPurify.sanitize(raw, {
      USE_PROFILES: { html: true },
      FORBID_TAGS: ["style", "form", "input", "button", "iframe", "object", "embed"],
      FORBID_ATTR: ["style", "srcset"],
    });
  }, [markdown]);

  return <article className="doc" dangerouslySetInnerHTML={{ __html: html }} />;
}
