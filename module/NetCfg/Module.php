<?php

namespace Modules\NetCfg;

use APP,
	CMenuItem,
	Zabbix\Core\CModule;

class Module extends CModule {

	public function init(): void {
		APP::Component()->get('menu.main')
			->findOrAdd(_('Monitoring'))
			->getSubmenu()
			->add((new CMenuItem('Configurações de rede'))->setAction('netcfg.view'));
	}
}
