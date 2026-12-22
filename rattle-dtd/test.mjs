import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parse, schema, expression } from './translate.mjs';
import { compile } from './automaton.mjs';

const book = parse(readFileSync('book.dtd', 'utf8'));
assert.equal(schema(book), readFileSync('specs/Schema.antt', 'utf8'));
assert.equal(expression(book.get('book').model), 'seq (tag E_title) (plus (tag E_chapter))');
assert.equal(expression(book.get('p').model), 'star (alt pcdata (tag E_br))');

const declarations = '<!ELEMENT a EMPTY><!ELEMENT b EMPTY>';
function model(content) {
  return parse('<!ELEMENT root ' + content + '>' + declarations);
}
for (const invalid of ['a', '(a|)', '(a|b,a)', '(#PCDATA|a)', '(#PCDATA|a|a)*',
  '(a,)', '(a ?)', '(a)**', '(missing)', '((a)', 'ANYTHING']) {
  assert.throws(() => model(invalid), SyntaxError, invalid);
}
for (const unsupported of ['<!ATTLIST a id ID #REQUIRED>', '<!ENTITY example "abc">',
  '<!ELEMENT a ANY>', '%include;', '<!-- broken -- comment -->']) {
  assert.throws(() => parse(declarations + unsupported), SyntaxError);
}
for (const ambiguous of ['((a,b?)?,b*)', '(a|a)', '(a*,a)', '((a,b)|(a,a))']) {
  assert.throws(() => compile(model(ambiguous)), /ambiguous/);
}
const models = ['ANY', 'EMPTY', '(#PCDATA)', '(#PCDATA | a | b)*',
  '(a,b?)', '(a|b)+', '((a,b)*,b?)', '((a?)+)', '((a,b)?,b*)'];
for (const content of models) compile(model(content));
console.log('Translation and rejection checks passed.');
