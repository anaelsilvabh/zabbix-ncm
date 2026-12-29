<?php

/**
 * @var CView $this
 * @var array $data
 */

// JSON_HEX_TAG prevents configuration text from closing the script element.
$json = json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE);

(new CHtmlPage())
	->setTitle('Configurações de rede')
	->addItem((new CDiv())->setId('netcfg'))
	->show();

(new CScriptTag('NetCfgView.init('.$json.');'))
	->setOnDocumentReady()
	->show();
