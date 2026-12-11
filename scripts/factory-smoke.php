#!/usr/bin/env php
<?php
/**
 * Smoke for Extension detection + SignerFactory / Signers / Readers wiring.
 *
 * ddev (with extension):
 *   ddev exec -- php8.5 -d extension=/var/www/html/c2pa-php/target/release/libc2pa.so \
 *     /var/www/html/c2patool_wrapper/scripts/factory-smoke.php
 *
 * ddev (CLI-only):
 *   ddev exec -- php8.5 /var/www/html/c2patool_wrapper/scripts/factory-smoke.php
 */

declare(strict_types=1);

$autoload = dirname(__DIR__) . '/vendor/autoload.php';
if (!is_file($autoload)) {
  $autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
}
if (!is_file($autoload)) {
  fwrite(STDERR, "autoload not found\n");
  exit(1);
}
require $autoload;

use Jrglasgow\C2paTool\Extension;
use Jrglasgow\C2paTool\SignerFactory;
use Jrglasgow\C2paTool\Signers;
use Jrglasgow\C2paTool\Signer;
use Jrglasgow\C2paTool\Contracts\SignerInterface;

echo 'extension_available=' . (Extension::isAvailable() ? 'yes' : 'no') . PHP_EOL;
echo 'reader_available=' . (Extension::readerAvailable() ? 'yes' : 'no') . PHP_EOL;

if (Extension::isAvailable()) {
  $signer = SignerFactory::createLocal(
    cert_path: '/tmp/does-not-need-to-exist-for-construct.pem',
    key_path: '',
    algorithm: 'es256',
  );
  if (!($signer instanceof \C2PA\Signer)) {
    fwrite(STDERR, "FAIL: expected \\C2PA\\Signer instance\n");
    exit(2);
  }
  echo 'factory_backend=extension class=' . get_class($signer) . PHP_EOL;
  echo 'is_extension_signer=' . (Signers::isExtensionSigner($signer) ? 'yes' : 'no') . PHP_EOL;
}
else {
  try {
    SignerFactory::createLocal('/tmp/x.pem', '/tmp/x.key');
    fwrite(STDERR, "FAIL: expected InvalidArgumentException without Tool\n");
    exit(3);
  }
  catch (InvalidArgumentException $e) {
    echo 'cli_requires_tool=yes' . PHP_EOL;
  }
  SignerFactory::createTool();
  $ref = new ReflectionClass(Signer::class);
  if (!$ref->implementsInterface(SignerInterface::class)) {
    fwrite(STDERR, "FAIL: Signer must implement SignerInterface\n");
    exit(4);
  }
  echo 'cli_implements_interface=yes' . PHP_EOL;
  echo 'factory_backend=cli' . PHP_EOL;
}

echo "FACTORY_SMOKE_OK\n";
