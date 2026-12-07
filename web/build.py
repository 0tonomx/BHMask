"""Rebuild the bundled app using only Python's standard library."""

import base64
import hashlib
from pathlib import Path

base = Path(__file__).resolve().parent


def read(name):
    return (base / name).read_text(encoding="utf-8")


def encoded(data):
    return base64.b64encode(data).decode("ascii")


worker = "\n".join(
    read(name)
    for name in ("vendor.js", "matcher.js", "relationships.js", "worker.js")
)
ui = read("graph.js") + "\n" + read("ui.js")
css = read("base.css") + "\n" + read("app.css")
for token, filename in (("__SANS__", "sans.woff2"), ("__MONO__", "mono.woff2")):
    css = css.replace(token, encoded((base / filename).read_bytes()))
# The base stylesheet already embeds the local font faces.
css += '\n:root { --sans: "DM Sans", sans-serif; --mono: "IBM Plex Mono", monospace; }\n'
# Canvas resolves its short family names independently of CSS variables.
css += '\n@font-face { font-family: Sans; src: url(data:font/woff2;base64,'
css += encoded((base / "sans.woff2").read_bytes())
css += ') format("woff2"); font-weight: 100 1000; }\n'
css += '@font-face { font-family: Mono; src: url(data:font/woff2;base64,'
css += encoded((base / "mono.woff2").read_bytes()) + ') format("woff2"); }\n'
licenses = read("LICENSES.txt")
assert "</script" not in (worker + ui + licenses).lower()
logo = encoded((base / "helmet.webp").read_bytes())
replacements = {
    "__UI_HASH__": encoded(hashlib.sha256(ui.encode()).digest()),
    "__STYLE__": css,
    "__WORKER__": worker,
    "__UI__": ui,
    "__LOGO__": logo,
    "__LICENSES__": licenses,
}
markup = read("layout.html")
for token, value in replacements.items():
    assert markup.count(token) == 1, token
    markup = markup.replace(token, value)
(base / "index.html").write_text(markup, encoding="utf-8")
(base.parent / "BHMask-Resolver.html").write_text(markup, encoding="utf-8")
print("Built BHMask app and portable fallback.")
