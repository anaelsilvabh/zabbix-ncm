/* Renders the comparison page. Configuration text is untrusted: only textContent is used. */
(function () {
	'use strict';

	const KIND_LABEL = {running: 'Running', startup: 'Startup', candidate: 'Candidate'};

	function el(tag, className, text) {
		const node = document.createElement(tag);
		if (className) { node.className = className; }
		if (text !== undefined && text !== null) { node.textContent = text; }
		return node;
	}

	function when(clock) {
		return new Date(clock * 1000).toLocaleString('pt-BR');
	}

	function versionLabel(v) {
		return KIND_LABEL[v.kind] + ' · ' + when(v.clock) + (v.current ? ' (atual)' : '') +
			' · ' + v.hash.slice(0, 8);
	}

	function go(params) {
		const url = new URL('zabbix.php', window.location.href);
		url.searchParams.set('action', 'netcfg.view');
		for (const [key, value] of Object.entries(params)) {
			if (value) { url.searchParams.set(key, value); }
		}
		window.location.assign(url.href);
	}

	function select(label, options, selected, onChange) {
		const wrap = el('label', 'netcfg-field', label + ' ');
		const node = el('select');
		for (const [value, text] of options) {
			const option = el('option', '', text);
			option.value = value;
			option.selected = value === selected;
			node.appendChild(option);
		}
		node.addEventListener('change', () => onChange(node.value));
		wrap.appendChild(node);
		return wrap;
	}

	function button(text, onClick, disabled) {
		const node = el('button', 'btn-alt', text);
		node.type = 'button';
		node.disabled = !!disabled;
		node.addEventListener('click', onClick);
		return node;
	}

	function cell(row, side, marks) {
		const text = row[side];
		const td = el('td', 'netcfg-code netcfg-' + side);
		if (marks) {
			const end = text.length - marks.end;
			td.append(
				document.createTextNode(text.slice(0, marks.start)),
				el('mark', '', text.slice(marks.start, end)),
				document.createTextNode(text.slice(end))
			);
		}
		else { td.textContent = text; }
		return td;
	}

	function renderTable(rows) {
		const table = el('table', 'netcfg-diff');
		const body = el('tbody');
		// Fixed layout takes widths from the columns; the first row may be a single spanning cell.
		const columns = el('colgroup');
		columns.append(el('col', 'netcfg-col-no'), el('col'), el('col', 'netcfg-col-no'), el('col'));
		table.appendChild(columns);
		for (const row of rows) {
			const tr = el('tr', 'netcfg-row-' + row.type);
			if (row.type === 'skip') {
				const td = el('td', '', '⋯ ' + row.count + ' linhas iguais ⋯');
				td.colSpan = 4;
				tr.appendChild(td);
			}
			else {
				const marks = row.type === 'change' ? NetCfgDiff.inline(row.left, row.right) : null;
				tr.append(
					el('td', 'netcfg-no', row.leftNo), cell(row, 'left', marks),
					el('td', 'netcfg-no', row.rightNo), cell(row, 'right', marks)
				);
			}
			body.appendChild(tr);
		}
		table.appendChild(body);
		return table;
	}

	function init(data) {
		const root = document.getElementById('netcfg');
		const bar = el('div', 'netcfg-bar');
		root.appendChild(bar);

		bar.appendChild(select('Equipamento',
			[['', 'Selecione…']].concat(data.hosts.map((h) => [h.hostid, h.name])),
			data.hostid, (hostid) => go({hostid})));

		if (!data.hostid) {
			if (!data.hosts.length) {
				root.appendChild(el('p', '', 'Nenhum host com o template "Network Config Backup" foi encontrado.'));
			}
			return;
		}
		if (data.status) { root.appendChild(el('p', 'netcfg-error', data.status)); }
		if (!data.versions.length) {
			root.appendChild(el('p', '', 'Ainda não há configurações coletadas para este equipamento.'));
			return;
		}

		const options = data.versions.map((v) => [v.id, versionLabel(v)]);
		const pick = (a, b) => go({hostid: data.hostid, a, b});
		bar.appendChild(select('De', options, data.a, (a) => pick(a, data.b)));
		bar.appendChild(select('Para', options, data.b, (b) => pick(data.a, b)));
		bar.appendChild(button('⇄ Inverter', () => pick(data.b, data.a)));

		const running = data.versions.filter((v) => v.kind === 'running');
		const other = data.versions.find((v) => v.current && v.kind !== 'running');
		if (other && running.length) {
			bar.appendChild(button(KIND_LABEL[other.kind] + ' × Running', () => pick(other.id, running[0].id)));
		}
		bar.appendChild(button('Última alteração', () => pick(running[1].id, running[0].id), running.length < 2));

		if (!data.left || !data.right) {
			root.appendChild(el('p', 'netcfg-error', 'O conteúdo da versão selecionada não está mais no histórico.'));
			return;
		}

		const rows = NetCfgDiff.diffRows(data.left.text, data.right.text);
		const count = (type) => rows.filter((r) => r.type === type).length;
		const changed = rows.some((r) => r.type !== 'equal');

		const summary = el('div', 'netcfg-bar');
		summary.appendChild(el('strong', changed ? 'netcfg-different' : 'netcfg-same', changed
			? count('change') + ' alteradas, ' + count('add') + ' incluídas, ' + count('del') + ' removidas'
			: 'Sem diferenças'));

		const onlyLabel = el('label', 'netcfg-field');
		const only = el('input');
		only.type = 'checkbox';
		only.checked = changed;
		onlyLabel.append(only, document.createTextNode(' Somente diferenças'));
		summary.appendChild(onlyLabel);

		const holder = el('div', 'netcfg-holder');
		let position = -1;
		const jump = (step) => {
			const blocks = Array.from(holder.querySelectorAll('tr:not(.netcfg-row-equal):not(.netcfg-row-skip)'))
				.filter((tr) => !tr.previousElementSibling
					|| /netcfg-row-(equal|skip)/.test(tr.previousElementSibling.className));
			if (!blocks.length) { return; }
			position = position < 0 && step < 0
				? blocks.length - 1
				: (position + step + blocks.length) % blocks.length;
			blocks[position].scrollIntoView({block: 'center'});
		};
		summary.appendChild(button('▲ Anterior', () => jump(-1), !changed));
		summary.appendChild(button('▼ Próxima', () => jump(1), !changed));

		const draw = () => {
			position = -1;
			holder.replaceChildren(renderTable(only.checked ? NetCfgDiff.collapse(rows, 3) : rows));
		};
		only.addEventListener('change', draw);

		root.append(summary, holder);
		draw();
	}

	window.NetCfgView = {init};
})();
