// Markdown for approval previews: pure functions from text to a small tree of plain objects.
// pwa_views.py reads this file at import, strips the module keywords and adds it to the page
// script; node:test loads it as a module (tests/js/markdown-logic.test.mjs). No DOM here, and no
// HTML ever: the page builds elements from this tree with textContent, so raw HTML in the source
// stays visible text. Images are never loaded and links are not followed: the page shows the
// link text with its target, so an approver sees where it points without leaving the request.
//
// Blocks: {t:'h', level, inl} {t:'p', inl} {t:'code', lang, text} {t:'quote', blocks} {t:'hr'}
//   {t:'ul'|'ol', start, items:[{check: null|true|false, blocks}]} {t:'table', head, rows}
// Inline: {t:'text', v} {t:'code', v} {t:'strong'|'em'|'del', c} {t:'link', c, href}
//   {t:'img', alt, href} {t:'br'}

export const MAX_DEPTH = 8;

const FENCE = /^ {0,3}(\x60{3,}|~{3,})\s*([^\x60\s]*)[^\x60]*$/;
const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/;
const RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const QUOTE = /^ {0,3}> ?/;
const ITEM = /^( {0,3})([-*+]|(\d{1,9})[.)])([ \t]+|$)(.*)$/;
const TABLE_RULE = /^ *\|? *:?-+:? *(?:\| *:?-+:? *)*\|? *$/;
const TASK = /^\[([ xX])\][ \t]+/;

const blank = (line) => line.trim() === '';

function itemKind(match) {
  return match[3] === undefined ? 'ul' : 'ol';
}

function startsBlock(line) {
  return FENCE.test(line) || HEADING.test(line) || RULE.test(line) || QUOTE.test(line)
    || ITEM.test(line);
}

function splitRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const cells = [];
  let cur = '';
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '\\' && s[i + 1] === '|') {
      cur += '|';
      i += 1;
    } else if (s[i] === '|') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += s[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

function parseList(lines, i, depth) {
  const first = ITEM.exec(lines[i]);
  const kind = itemKind(first);
  const list = {t: kind, start: kind === 'ol' ? Number(first[3]) : 1, items: []};
  while (i < lines.length) {
    const m = ITEM.exec(lines[i]);
    if (m === null || itemKind(m) !== kind) break;
    const offset = m[1].length + m[2].length + Math.max(1, Math.min(m[4].length, 4));
    const body = [m[5]];
    i += 1;
    while (i < lines.length) {
      const line = lines[i];
      if (blank(line)) {
        // A blank line ends the item unless indented content follows it.
        let j = i;
        while (j < lines.length && blank(lines[j])) j += 1;
        if (j < lines.length && /^\s+/.test(lines[j]) && lines[j].search(/\S/) >= offset) {
          for (; i < j; i += 1) body.push('');
          continue;
        }
        break;
      }
      const indent = line.search(/\S/);
      if (indent >= Math.min(offset, 2) && indent > m[1].length) {
        body.push(line.slice(Math.min(indent, offset)));
        i += 1;
      } else if (!startsBlock(line) && !blank(body[body.length - 1])) {
        body.push(line); // a lazy continuation of the item's paragraph
        i += 1;
      } else {
        break;
      }
    }
    let check = null;
    const task = TASK.exec(body[0]);
    if (task !== null) {
      check = task[1] !== ' ';
      body[0] = body[0].slice(task[0].length);
    }
    list.items.push({check, blocks: parseLines(body, depth + 1)});
    while (i < lines.length && blank(lines[i])) {
      const next = lines.slice(i).find((l) => !blank(l));
      const nm = next === undefined ? null : ITEM.exec(next);
      if (nm === null || itemKind(nm) !== kind) return [list, i];
      i += 1;
    }
  }
  return [list, i];
}

function paragraph(text, depth) {
  return {t: 'p', inl: parseInline(text, depth)};
}

function parseLines(lines, depth) {
  const out = [];
  if (depth >= MAX_DEPTH) {
    const rest = lines.filter((l) => !blank(l)).join('\n');
    return rest ? [paragraph(rest, depth)] : [];
  }
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (blank(line)) {
      i += 1;
      continue;
    }
    const fence = FENCE.exec(line);
    if (fence !== null) {
      const mark = fence[1];
      const code = [];
      i += 1;
      while (i < lines.length) {
        const close = lines[i].trim();
        if (close.startsWith(mark[0].repeat(mark.length)) && /^([\x60~])\1*$/.test(close)) {
          i += 1;
          break;
        }
        code.push(lines[i]);
        i += 1;
      }
      out.push({t: 'code', lang: fence[2], text: code.join('\n')});
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading !== null) {
      out.push({t: 'h', level: heading[1].length, inl: parseInline(heading[2] || '', depth)});
      i += 1;
      continue;
    }
    if (RULE.test(line)) {
      out.push({t: 'hr'});
      i += 1;
      continue;
    }
    if (QUOTE.test(line)) {
      const inner = [];
      while (i < lines.length && !blank(lines[i])) {
        if (QUOTE.test(lines[i])) inner.push(lines[i].replace(QUOTE, ''));
        else if (startsBlock(lines[i])) break;
        else inner.push(lines[i]);
        i += 1;
      }
      out.push({t: 'quote', blocks: parseLines(inner, depth + 1)});
      continue;
    }
    if (ITEM.test(line)) {
      const [list, next] = parseList(lines, i, depth);
      out.push(list);
      i = next;
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length && TABLE_RULE.test(lines[i + 1])
        && lines[i + 1].includes('-')) {
      const head = splitRow(line).map((c) => parseInline(c, depth));
      const rows = [];
      i += 2;
      while (i < lines.length && !blank(lines[i]) && lines[i].includes('|')) {
        rows.push(splitRow(lines[i]).map((c) => parseInline(c, depth)));
        i += 1;
      }
      out.push({t: 'table', head, rows});
      continue;
    }
    const para = [line.trim()];
    i += 1;
    while (i < lines.length && !blank(lines[i]) && !startsBlock(lines[i])) {
      para.push(lines[i].trim());
      i += 1;
    }
    out.push(paragraph(para.join('\n'), depth));
  }
  return out;
}

/** The block tree of a Markdown document. */
export function parse(source) {
  return parseLines(String(source ?? '').replace(/\r\n?/g, '\n').split('\n'), 0);
}

const isWord = (ch) => ch !== undefined && /[\p{L}\p{N}]/u.test(ch);
const isSpace = (ch) => ch === undefined || /\s/.test(ch);

function push(out, node) {
  const last = out[out.length - 1];
  if (node.t === 'text' && last !== undefined && last.t === 'text') last.v += node.v;
  else out.push(node);
}

// The end of a delimited run starting at i (exclusive), or -1. Content must not start or end
// with a space, and an underscore run only closes before a non-word character.
function closing(s, i, mark) {
  const from = i + mark.length;
  if (isSpace(s[from])) return -1;
  if (mark[0] === '_' && isWord(s[i - 1])) return -1;
  let j = s.indexOf(mark, from + 1);
  while (j !== -1) {
    const ok = !isSpace(s[j - 1]) && !(mark[0] === '_' && isWord(s[j + mark.length]))
      && !(mark.length === 1 && s[j + 1] === mark);
    if (ok) return j;
    j = s.indexOf(mark, j + 1);
  }
  return -1;
}

// "[text](target)" at i: [text, target, end] or null. No nesting inside the brackets.
function bracketLink(s, i) {
  const close = s.indexOf(']', i + 1);
  if (close === -1 || s[close + 1] !== '(') return null;
  const end = s.indexOf(')', close + 2);
  if (end === -1) return null;
  const target = s.slice(close + 2, end).trim().split(/\s+/)[0] || '';
  return [s.slice(i + 1, close), target, end + 1];
}

/** The inline nodes of one paragraph, heading or cell. */
export function parseInline(source, depth = 0) {
  const s = String(source ?? '');
  const out = [];
  if (depth >= MAX_DEPTH) {
    for (const [k, part] of s.split('\n').entries()) {
      if (k > 0) out.push({t: 'br'});
      push(out, {t: 'text', v: part});
    }
    return out;
  }
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '\n') {
      out.push({t: 'br'});
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length && /[!-/:-@[-\x60{-~]/.test(s[i + 1])) {
      push(out, {t: 'text', v: s[i + 1]});
      i += 2;
      continue;
    }
    if (ch === '\x60') {
      const run = /^\x60+/.exec(s.slice(i))[0];
      const end = s.indexOf(run, i + run.length);
      if (end !== -1) {
        let code = s.slice(i + run.length, end).replace(/\n/g, ' ');
        if (code.length > 2 && code.startsWith(' ') && code.endsWith(' ')) code = code.slice(1, -1);
        out.push({t: 'code', v: code});
        i = end + run.length;
        continue;
      }
      push(out, {t: 'text', v: run});
      i += run.length;
      continue;
    }
    if (ch === '!' && s[i + 1] === '[') {
      const link = bracketLink(s, i + 1);
      if (link !== null) {
        out.push({t: 'img', alt: link[0], href: link[1]});
        i = link[2];
        continue;
      }
    }
    if (ch === '[') {
      const link = bracketLink(s, i);
      if (link !== null) {
        out.push({t: 'link', c: parseInline(link[0], depth + 1), href: link[1]});
        i = link[2];
        continue;
      }
    }
    const pair = s.slice(i, i + 2);
    if (pair === '**' || pair === '__' || pair === '~~') {
      const end = closing(s, i, pair);
      if (end !== -1) {
        const t = pair === '~~' ? 'del' : 'strong';
        out.push({t, c: parseInline(s.slice(i + 2, end), depth + 1)});
        i = end + 2;
        continue;
      }
    }
    if ((ch === '*' || ch === '_') && s[i + 1] !== ch) {
      const end = closing(s, i, ch);
      if (end !== -1 && end > i + 1) {
        out.push({t: 'em', c: parseInline(s.slice(i + 1, end), depth + 1)});
        i = end + 1;
        continue;
      }
    }
    push(out, {t: 'text', v: ch});
    i += 1;
  }
  return out;
}
