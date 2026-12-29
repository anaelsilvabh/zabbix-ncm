'use strict';

const test = require('node:test');
const assert = require('node:assert');
const {diffRows, collapse, inline} = require('../module/NetCfg/assets/js/netcfg.diff.js');

const side = (rows, name) => rows.filter((r) => r[name + 'No'] !== null).map((r) => r[name]).join('\n');

function lcsLength(a, b) {
	let previous = new Array(b.length + 1).fill(0);
	for (const x of a) {
		const current = [0];
		b.forEach((y, j) => current.push(x === y ? previous[j] + 1 : Math.max(previous[j + 1], current[j])));
		previous = current;
	}
	return previous[b.length];
}

test('random inputs: both sides are preserved and the diff is minimal', () => {
	let seed = 7;
	const random = (n) => (seed = (seed * 48271) % 2147483647) % n;
	const lines = () => Array.from({length: random(25)}, () => 'abcde'[random(5)]);

	for (let i = 0; i < 3000; i++) {
		const a = lines(), b = lines();
		const rows = diffRows(a.join('\n'), b.join('\n'));
		assert.strictEqual(side(rows, 'left'), a.join('\n'));
		assert.strictEqual(side(rows, 'right'), b.join('\n'));
		assert.strictEqual(rows.filter((r) => r.type === 'equal').length, lcsLength(a, b));
	}
});

test('large configuration with a few changes', () => {
	const a = Array.from({length: 30000}, (_, i) => 'line ' + i);
	const b = a.slice();
	b[100] = 'changed';
	b.splice(20000, 1);
	b.push('new');
	const rows = diffRows(a.join('\n'), b.join('\n'));
	assert.deepStrictEqual(rows.filter((r) => r.type !== 'equal').map((r) => r.type), ['change', 'del', 'add']);
});

test('collapse keeps context and counts hidden lines', () => {
	const a = 'a\nb\nc\nd\ne\nf\ng';
	const out = collapse(diffRows(a, a.replace('d', 'x')), 1);
	assert.deepStrictEqual(out.map((r) => r.type), ['skip', 'equal', 'change', 'equal', 'skip']);
	assert.strictEqual(out[0].count, 2);
});

test('inline highlight boundaries', () => {
	assert.deepStrictEqual(inline('ip 10.0.0.1 x', 'ip 10.0.0.25 x'), {start: 10, end: 2});
});
