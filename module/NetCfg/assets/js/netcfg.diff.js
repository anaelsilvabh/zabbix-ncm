/* Line diff (Myers, linear space) producing side by side rows. No DOM access. */
(function (root) {
	'use strict';

	// Finds a middle snake of a[aLo..aHi) / b[bLo..bHi); returns [x, y, u, v].
	function middleSnake(a, aLo, aHi, b, bLo, bHi) {
		const n = aHi - aLo, m = bHi - bLo, delta = n - m, odd = (delta & 1) !== 0;
		const max = Math.ceil((n + m) / 2), size = 2 * max + 3, mid = max + 1;
		const fwd = new Int32Array(size), bwd = new Int32Array(size);

		for (let d = 0; d <= max; d++) {
			for (let k = -d; k <= d; k += 2) {
				let x = (k === -d || (k !== d && fwd[mid + k - 1] < fwd[mid + k + 1]))
					? fwd[mid + k + 1] : fwd[mid + k - 1] + 1;
				let y = x - k;
				const x0 = x, y0 = y;
				while (x < n && y < m && a[aLo + x] === b[bLo + y]) { x++; y++; }
				fwd[mid + k] = x;

				const r = delta - k;
				if (odd && r >= -(d - 1) && r <= d - 1 && x + bwd[mid + r] >= n) {
					return [aLo + x0, bLo + y0, aLo + x, bLo + y];
				}
			}
			for (let k = -d; k <= d; k += 2) {
				let x = (k === -d || (k !== d && bwd[mid + k - 1] < bwd[mid + k + 1]))
					? bwd[mid + k + 1] : bwd[mid + k - 1] + 1;
				let y = x - k;
				const x0 = x, y0 = y;
				while (x < n && y < m && a[aHi - 1 - x] === b[bHi - 1 - y]) { x++; y++; }
				bwd[mid + k] = x;

				const f = delta - k;
				if (!odd && f >= -d && f <= d && x + fwd[mid + f] >= n) {
					return [aHi - x, bHi - y, aHi - x0, bHi - y0];
				}
			}
		}
		throw new Error('diff: middle snake not found');
	}

	function walk(a, aLo, aHi, b, bLo, bHi, ops) {
		while (aLo < aHi && bLo < bHi && a[aLo] === b[bLo]) {
			ops.push(['equal', aLo++, bLo++]);
		}
		let tail = 0;
		while (aLo < aHi && bLo < bHi && a[aHi - 1] === b[bHi - 1]) {
			aHi--; bHi--; tail++;
		}

		if (aLo === aHi) {
			while (bLo < bHi) { ops.push(['add', null, bLo++]); }
		}
		else if (bLo === bHi) {
			while (aLo < aHi) { ops.push(['del', aLo++, null]); }
		}
		else {
			const [x, y, u, v] = middleSnake(a, aLo, aHi, b, bLo, bHi);
			walk(a, aLo, x, b, bLo, y, ops);
			for (let i = 0; i < u - x; i++) { ops.push(['equal', x + i, y + i]); }
			walk(a, u, aHi, b, v, bHi, ops);
		}

		for (let i = 0; i < tail; i++) { ops.push(['equal', aHi + i, bHi + i]); }
	}

	function split(text) {
		return text === '' ? [] : text.split('\n');
	}

	// Rows: {type: 'equal'|'change'|'del'|'add', left, leftNo, right, rightNo}
	function diffRows(textA, textB) {
		const a = split(textA), b = split(textB), ops = [], rows = [];
		walk(a, 0, a.length, b, 0, b.length, ops);

		let dels = [], adds = [];
		const flush = () => {
			for (let i = 0; i < Math.max(dels.length, adds.length); i++) {
				const l = i < dels.length ? dels[i] : null, r = i < adds.length ? adds[i] : null;
				rows.push({
					type: l === null ? 'add' : (r === null ? 'del' : 'change'),
					left: l === null ? '' : a[l], leftNo: l === null ? null : l + 1,
					right: r === null ? '' : b[r], rightNo: r === null ? null : r + 1
				});
			}
			dels = [];
			adds = [];
		};

		for (const [type, i, j] of ops) {
			if (type === 'del') { dels.push(i); }
			else if (type === 'add') { adds.push(j); }
			else {
				flush();
				rows.push({type: 'equal', left: a[i], leftNo: i + 1, right: b[j], rightNo: j + 1});
			}
		}
		flush();
		return rows;
	}

	// Replaces long unchanged stretches with {type: 'skip', count}.
	function collapse(rows, context) {
		const keep = new Uint8Array(rows.length);
		rows.forEach((row, i) => {
			if (row.type !== 'equal') {
				keep.fill(1, Math.max(0, i - context), Math.min(rows.length, i + context + 1));
			}
		});

		const out = [];
		let skipped = 0;
		rows.forEach((row, i) => {
			if (keep[i]) {
				if (skipped) { out.push({type: 'skip', count: skipped}); skipped = 0; }
				out.push(row);
			}
			else { skipped++; }
		});
		if (skipped) { out.push({type: 'skip', count: skipped}); }
		return out;
	}

	// Common prefix / suffix lengths, used to highlight the changed part of a line.
	function inline(left, right) {
		let start = 0, end = 0;
		const max = Math.min(left.length, right.length);
		while (start < max && left[start] === right[start]) { start++; }
		while (end < max - start && left[left.length - 1 - end] === right[right.length - 1 - end]) { end++; }
		return {start, end};
	}

	const api = {diffRows, collapse, inline};
	if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
	else { root.NetCfgDiff = api; }
})(this);
