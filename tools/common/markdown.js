// Escape-first Markdown renderer for OSV advisory text, shared by the review page and the packets.
// Everything is escaped before any markup is added, and only http(s) links become anchors,
// so advisory text can never inject HTML. Provides esc(), inline() and md().
const esc = s => String(s ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
const LINK = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
function inline(s){
  const re = /`([^`\n]+)`|\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)|(https?:\/\/[^\s<>"'`]+)|\*\*([^*\n]+)\*\*/g;
  let out = "", last = 0, m;
  while ((m = re.exec(s))){
    out += esc(s.slice(last, m.index)); last = re.lastIndex;
    if (m[1] !== undefined) out += `<code>${esc(m[1])}</code>`;
    else if (m[2] !== undefined) out += LINK(m[3], esc(m[2]));
    else if (m[4] !== undefined){ const url = m[4].replace(/[.,;:!?)\]]+$/, ""); out += LINK(url, esc(url)); last -= m[4].length - url.length; re.lastIndex = last; }
    else out += `<strong>${esc(m[5])}</strong>`;
  }
  return out + esc(s.slice(last));
}
function md(src){
  if (!src) return '<p class="muted">No advisory text.</p>';
  const lines = String(src).replace(/\r\n?/g, "\n").split("\n"), out = [];
  let para = [], list = null, code = null;
  const flushPara = () => { if (para.length) out.push(`<p>${para.map(inline).join("<br>")}</p>`); para = []; };
  const flushList = () => { if (list) out.push(`<${list.tag}>${list.items.map(i => `<li>${inline(i)}</li>`).join("")}</${list.tag}>`); list = null; };
  const flush = () => { flushPara(); flushList(); };
  const pushCode = (body, lang) => out.push(`<pre${lang ? ` data-lang="${esc(lang)}"` : ""}><code>${esc(body.replace(/\n+$/, ""))}</code></pre>`);
  for (let i = 0; i < lines.length; i++){
    const line = lines[i];
    if (code){ if (/^\s*(```|~~~)/.test(line)){ pushCode(code.body.join("\n"), code.lang); code = null; } else code.body.push(line); continue; }
    const fence = line.match(/^\s*(```|~~~)\s*([\w+-]*)/);
    if (fence){ flush(); code = {lang:fence[2], body:[]}; continue; }
    if (/^( {4}|\t)/.test(line) && !list && !para.length){   // indented code block
      const body = []; while (i < lines.length && (/^( {4}|\t)/.test(lines[i]) || (lines[i].trim() === "" && /^( {4}|\t)/.test(lines[i + 1] || "")))) body.push(lines[i++].replace(/^( {4}|\t)/, ""));
      i--; flush(); pushCode(body.join("\n")); continue;
    }
    if (!line.trim()){ flush(); continue; }
    const h = line.match(/^\s*#{1,6}\s+(.*)$/);
    if (h){ flush(); out.push(`<h4>${inline(h[1])}</h4>`); continue; }
    const li = line.match(/^\s*([-*+]|\d+[.)])\s+(.*)$/);
    if (li){ flushPara(); const tag = /\d/.test(li[1]) ? "ol" : "ul"; if (!list || list.tag !== tag){ flushList(); list = {tag, items:[]}; } list.items.push(li[2]); continue; }
    if (list && /^\s{2,}\S/.test(line)){ list.items[list.items.length - 1] += " " + line.trim(); continue; }
    const q = line.match(/^\s*>\s?(.*)$/);
    if (q){ flush(); out.push(`<blockquote>${inline(q[1])}</blockquote>`); continue; }
    flushList(); para.push(line);
  }
  if (code) pushCode(code.body.join("\n"), code.lang);
  flush();
  return out.join("");
}
