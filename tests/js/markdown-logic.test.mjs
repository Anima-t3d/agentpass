import assert from 'node:assert/strict';
import test from 'node:test';
import * as md from '../../src/agentpass/passkey/static/markdown-logic.mjs';

const text = (v) => ({t: 'text', v});

test('headings, paragraphs and soft line breaks', () => {
  assert.deepEqual(md.parse('# Title\n\nFirst line\nsecond line\n\n### Small'), [
    {t: 'h', level: 1, inl: [text('Title')]},
    {t: 'p', inl: [text('First line'), {t: 'br'}, text('second line')]},
    {t: 'h', level: 3, inl: [text('Small')]},
  ]);
});

test('a hash without a space is a paragraph, not a heading', () => {
  assert.deepEqual(md.parse('#hashtag'), [{t: 'p', inl: [text('#hashtag')]}]);
});

test('inline code, strong, emphasis and strikethrough', () => {
  assert.deepEqual(md.parseInline('a `x*y` **b** *c* _d_ ~~e~~'), [
    text('a '), {t: 'code', v: 'x*y'}, text(' '),
    {t: 'strong', c: [text('b')]}, text(' '),
    {t: 'em', c: [text('c')]}, text(' '),
    {t: 'em', c: [text('d')]}, text(' '),
    {t: 'del', c: [text('e')]},
  ]);
});

test('an unclosed marker stays literal text', () => {
  assert.deepEqual(md.parseInline('2 * 3 and **open'), [text('2 * 3 and **open')]);
});

test('snake_case words are not emphasis', () => {
  assert.deepEqual(md.parseInline('use my_var_name here'), [text('use my_var_name here')]);
});

test('links keep their target; images are never loaded, only named', () => {
  assert.deepEqual(md.parseInline('see [docs](https://x.test/a) ![logo](https://x.test/l.png)'), [
    text('see '), {t: 'link', c: [text('docs')], href: 'https://x.test/a'}, text(' '),
    {t: 'img', alt: 'logo', href: 'https://x.test/l.png'},
  ]);
});

test('fenced code keeps its text exactly, with the language', () => {
  assert.deepEqual(md.parse('```js\nconst a = **1**;\n  <b>x</b>\n```'), [
    {t: 'code', lang: 'js', text: 'const a = **1**;\n  <b>x</b>'},
  ]);
});

test('an unclosed fence runs to the end', () => {
  assert.deepEqual(md.parse('```\nnever closed'), [{t: 'code', lang: '', text: 'never closed'}]);
});

test('bullet and ordered lists, with task boxes', () => {
  assert.deepEqual(md.parse('- one\n- [x] done\n* [ ] todo\n\n3. three\n4. four'), [
    {t: 'ul', start: 1, items: [
      {check: null, blocks: [{t: 'p', inl: [text('one')]}]},
      {check: true, blocks: [{t: 'p', inl: [text('done')]}]},
      {check: false, blocks: [{t: 'p', inl: [text('todo')]}]},
    ]},
    {t: 'ol', start: 3, items: [
      {check: null, blocks: [{t: 'p', inl: [text('three')]}]},
      {check: null, blocks: [{t: 'p', inl: [text('four')]}]},
    ]},
  ]);
});

test('an indented line nests a list inside the item', () => {
  const [list] = md.parse('- parent\n  - child');
  assert.equal(list.t, 'ul');
  assert.deepEqual(list.items[0].blocks, [
    {t: 'p', inl: [text('parent')]},
    {t: 'ul', start: 1, items: [{check: null, blocks: [{t: 'p', inl: [text('child')]}]}]},
  ]);
});

test('blockquotes and horizontal rules', () => {
  assert.deepEqual(md.parse('> quoted\n> more\n\n---'), [
    {t: 'quote', blocks: [{t: 'p', inl: [text('quoted'), {t: 'br'}, text('more')]}]},
    {t: 'hr'},
  ]);
});

test('pipe tables with a header row', () => {
  assert.deepEqual(md.parse('| A | B |\n|---|:-:|\n| 1 | `2` |'), [
    {t: 'table', head: [[text('A')], [text('B')]], rows: [[[text('1')], [{t: 'code', v: '2'}]]]},
  ]);
});

test('raw HTML is shown as text, never as markup', () => {
  assert.deepEqual(md.parse('<script>alert(1)</script>'),
    [{t: 'p', inl: [text('<script>alert(1)</script>')]}]);
});

test('nesting stops at a fixed depth instead of recursing without end', () => {
  const deep = Array.from({length: 50}, () => '>').join(' ') + ' bottom';
  const blocks = md.parse(deep);
  let depth = 0;
  let node = blocks[0];
  while (node && node.t === 'quote') {
    depth += 1;
    node = node.blocks[0];
  }
  assert.ok(depth <= md.MAX_DEPTH, `depth ${depth}`);
  assert.ok(JSON.stringify(blocks).includes('bottom'));
});

test('nothing in a fence line or a link target is dropped', () => {
  assert.deepEqual(md.parse('```js  rm -rf / hidden\nx\n```'),
    [{t: 'code', lang: 'js  rm -rf / hidden', text: 'x'}]);
  assert.deepEqual(md.parseInline('[a](https://x.test "and this title")'),
    [{t: 'link', c: [{t: 'text', v: 'a'}], href: 'https://x.test "and this title"'}]);
});
