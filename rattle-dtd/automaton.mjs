// Specialize a content model into a finite set of remaining obligations.
// The checker independently verifies every result against Model.antt.
import { expression, symbol } from './translate.mjs';

const reject = { kind: 'reject' };
const done = { kind: 'done' };

function nullable(r) {
  switch (r.kind) {
    case 'seq': return nullable(r.left) && nullable(r.right);
    case 'alt': return nullable(r.left) || nullable(r.right);
    case 'plus': return nullable(r.body);
    case 'tag': case 'pcdata': case 'reject': return false;
    default: return true;
  }
}

function followedBy(a, b) {
  if (a === reject) return reject;
  if (a === done) return b;
  return { kind: 'seq', left: a, right: b };
}

function choice(a, b) {
  if (a === reject) return b;
  if (b === reject) return a;
  throw new Error('ambiguous DTD content model');
}

function consume(r, token) {
  if (r.kind === 'EMPTY') return reject;
  if (token === 'Space' || token === 'Misc') return r;
  switch (r.kind) {
    case 'ANY': return r;
    case 'done': case 'reject': return reject;
    case 'tag': return r.name === token ? done : reject;
    case 'pcdata': return token === 'Text' ? done : reject;
    case 'optional': return consume(r.body, token);
    case 'star': return followedBy(consume(r.body, token), r);
    case 'plus': return followedBy(consume(r.body, token), { kind: 'star', body: r.body });
    case 'alt': return choice(consume(r.left, token), consume(r.right, token));
    case 'seq': {
      const first = followedBy(consume(r.left, token), r.right);
      return nullable(r.left) ? choice(first, consume(r.right, token)) : first;
    }
    default: throw new Error('unknown model ' + r.kind);
  }
}

export function compile(elements) {
  const tokens = [...Array.from(elements.keys(), symbol), 'Text', 'Space', 'Misc'];
  if (tokens.length > 255) throw new Error('too many element names for the byte protocol');
  const states = new Map();
  function intern(model) {
    const key = expression(model);
    if (!states.has(key)) {
      states.set(key, { name: 'S' + states.size, model, final: nullable(model) });
    }
    return states.get(key).name;
  }

  const initial = new Map();
  for (const [name, { model }] of elements) initial.set(symbol(name), intern(model));
  for (const t of ['Text', 'Space', 'Misc']) initial.set(t, intern(reject));

  // Map iteration includes states discovered while visiting earlier rows.
  for (const state of states.values()) {
    state.next = new Map();
    for (const t of tokens) state.next.set(t, intern(consume(state.model, t)));
  }
  return { tokens, initial, states: [...states.values()] };
}
