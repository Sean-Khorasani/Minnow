import { marked } from "marked";
import DOMPurify from "dompurify";

marked.setOptions({
  gfm: true,
  breaks: true,
});

/* Render markdown to sanitized HTML. Streaming text is re-rendered on every
 * chunk but the result is small; DOMPurify keeps script injection out. */
export function renderMarkdown(text) {
  if (!text) return "";
  const raw = marked.parse(text, { async: false });
  return DOMPurify.sanitize(raw, {
    USE_PROFILES: { html: true },
    ADD_ATTR: ["target"],
  });
}