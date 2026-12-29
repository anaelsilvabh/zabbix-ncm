<?php

namespace Modules\NetCfg\Actions;

use API,
	CController,
	CControllerResponseData,
	CControllerResponseFatal,
	CRoleHelper;

class ConfigView extends CController {

	private const KINDS = ['running', 'startup', 'candidate'];

	public function init(): void {
		$this->disableCsrfValidation();
	}

	protected function checkInput(): bool {
		$valid = $this->validateInput([
			'hostid' => 'db hosts.hostid',
			'a' => 'string',
			'b' => 'string'
		]);

		if (!$valid) {
			$this->setResponse(new CControllerResponseFatal());
		}

		return $valid;
	}

	protected function checkPermissions(): bool {
		return $this->checkAccess(CRoleHelper::UI_MONITORING_LATEST_DATA);
	}

	protected function doAction(): void {
		$data = [
			'hosts' => $this->getHosts(),
			'hostid' => '',
			'status' => '',
			'versions' => [],
			'a' => '',
			'b' => '',
			'left' => null,
			'right' => null
		];

		$hostid = (string) $this->getInput('hostid', '');

		// Only hosts returned by the API (that is, readable by this user) are accepted.
		if (in_array($hostid, array_column($data['hosts'], 'hostid'), true)) {
			$data['hostid'] = $hostid;
			$items = $this->getItems($hostid);
			$data['status'] = $this->getStatus($items);
			$archive = $this->getArchive($items);
			$data['versions'] = $this->getVersions($archive);

			if ($data['versions']) {
				$by_id = array_column($data['versions'], null, 'id');
				[$default_a, $default_b] = $this->getDefaultPair($data['versions']);
				$a = $this->getInput('a', '');
				$b = $this->getInput('b', '');
				$data['a'] = array_key_exists($a, $by_id) ? $a : $default_a;
				$data['b'] = array_key_exists($b, $by_id) ? $b : $default_b;
				$data['left'] = $this->getContent($archive, $by_id[$data['a']]);
				$data['right'] = $this->getContent($archive, $by_id[$data['b']]);
			}
		}

		$response = new CControllerResponseData($data);
		$response->setTitle('Configurações de rede');
		$this->setResponse($response);
	}

	private function getHosts(): array {
		$items = API::Item()->get([
			'output' => ['hostid'],
			'selectHosts' => ['name'],
			'filter' => ['key_' => 'netcfg.versions'],
			'templated' => false
		]);

		$hosts = [];
		foreach ($items as $item) {
			$hosts[] = ['hostid' => (string) $item['hostid'], 'name' => $item['hosts'][0]['name']];
		}
		usort($hosts, static fn(array $x, array $y): int => strnatcasecmp($x['name'], $y['name']));

		return $hosts;
	}

	private function getItems(string $hostid): array {
		$items = API::Item()->get([
			'output' => ['itemid', 'key_'],
			'hostids' => [$hostid],
			'filter' => ['key_' => ['netcfg.ok', 'netcfg.error', 'netcfg.versions']]
		]);

		return array_column($items, 'itemid', 'key_');
	}

	private function getLastValue(array $items, string $key, int $value_type, array $options = []): ?string {
		if (!array_key_exists($key, $items)) {
			return null;
		}

		$rows = API::History()->get($options + [
			'output' => ['clock', 'value'],
			'history' => $value_type,
			'itemids' => [$items[$key]],
			'sortfield' => 'clock',
			'sortorder' => ZBX_SORT_DOWN,
			'limit' => 1
		]);

		return $rows ? (string) $rows[0]['value'] : null;
	}

	private function getStatus(array $items): string {
		if ($this->getLastValue($items, 'netcfg.ok', ITEM_VALUE_TYPE_UINT64) !== '0') {
			return '';
		}

		$error = $this->getLastValue($items, 'netcfg.error', ITEM_VALUE_TYPE_STR);

		return 'A última coleta falhou'.($error !== null ? ': '.$error : '.');
	}

	private function getArchive(array $items): array {
		// Without maxValueSize the API returns only the first 64 KB of a JSON value.
		$value = $this->getLastValue($items, 'netcfg.versions', ITEM_VALUE_TYPE_JSON, ['maxValueSize' => null]);
		$archive = $value !== null ? json_decode($value, true) : null;

		return is_array($archive) ? $archive : [];
	}

	// Version list without the contents, newest first within each kind.
	private function getVersions(array $archive): array {
		$versions = [];

		foreach (self::KINDS as $kind) {
			foreach ($archive[$kind] ?? [] as $index => $version) {
				$versions[] = [
					'id' => $kind.'-'.$version['clock'].'-'.substr($version['h'], 0, 12),
					'kind' => $kind,
					'index' => $index,
					'hash' => $version['h'],
					'clock' => (int) $version['clock'],
					'current' => $index == 0
				];
			}
		}

		return $versions;
	}

	// Startup (or candidate) against running; platforms without it show the latest change.
	private function getDefaultPair(array $versions): array {
		$current = [];
		$running = [];

		foreach ($versions as $version) {
			if ($version['current']) {
				$current[$version['kind']] = $version['id'];
			}
			if ($version['kind'] === 'running') {
				$running[] = $version['id'];
			}
		}

		$newest = $running[0] ?? $versions[0]['id'];
		$saved = $current['startup'] ?? $current['candidate'] ?? $running[1] ?? $newest;

		return [$saved, $newest];
	}

	private function getContent(array $archive, array $version): ?array {
		$packed = base64_decode($archive[$version['kind']][$version['index']]['z'] ?? '', true);
		$text = $packed ? @gzuncompress($packed) : false;

		return $text !== false ? ['text' => $text] : null;
	}
}
