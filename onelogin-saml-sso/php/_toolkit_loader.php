<?php

/*********************************************************************************
Copyright (c) 2010-2014, OneLogin, Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the <organization> nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ONELOGIN, INC. BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 ********************************************************************************/
 
// Load phpseclib 3 and paragonie/constant_time_encoding (dependencies of xmlseclibs 4).
// The autoloader is appended, so a copy that another plugin or Composer already
// registered is used first.
if (!function_exists('onelogin_saml_extlib_autoload')) {
	function onelogin_saml_extlib_autoload($class)
	{
		static $prefixes = null;
		if ($prefixes === null) {
			$extlib = dirname(__FILE__).'/extlib/';
			$prefixes = array(
				'phpseclib3\\' => $extlib.'phpseclib/phpseclib/',
				'ParagonIE\\ConstantTime\\' => $extlib.'constant_time_encoding/src/',
			);
		}
		foreach ($prefixes as $prefix => $dir) {
			if (strncmp($class, $prefix, strlen($prefix)) === 0) {
				$file = $dir.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
				if (is_file($file)) {
					require $file;
				}
				return;
			}
		}
	}
	spl_autoload_register('onelogin_saml_extlib_autoload');
}

// Load xmlseclibs 4
if (!class_exists("\RobRichards\XMLSecLibs\XMLSecurityKey")) {
	$xmlseclibsSrcDir = dirname(__FILE__).'/extlib/xmlseclibs/src';

	include_once $xmlseclibsSrcDir.'/Utils/XPath.php';
	include_once $xmlseclibsSrcDir.'/XMLSecEnc.php';
	include_once $xmlseclibsSrcDir.'/XMLSecurityDSig.php';
	include_once $xmlseclibsSrcDir.'/XMLSecurityKey.php';
}

// Load php-saml
$libDir = dirname(__FILE__).'/lib/Saml2/';

$folderInfo = scandir($libDir);

foreach ($folderInfo as $element) {
    if (is_file($libDir.$element) && (substr($element, -4) === '.php')) {
        include_once $libDir.$element;
    }
}
