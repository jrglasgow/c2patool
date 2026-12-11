<?php

namespace Jrglasgow\C2paTool;

/**
 * Feature-detect the optional c2pa PHP extension.
 *
 * Hard rule for consumers: if the extension is unavailable, use the CLI
 * Signer / Tool path. Never require the extension for sites on the CLI stack.
 */
final class Extension {

  /**
   * Whether the c2pa extension and \C2PA\Signer class are loadable.
   */
  public static function isAvailable(): bool {
    return \extension_loaded('c2pa')
      && \class_exists(\C2PA\Signer::class, FALSE);
  }

  /**
   * Whether the extension Reader API is available.
   */
  public static function readerAvailable(): bool {
    return self::isAvailable()
      && \class_exists(\C2PA\Reader::class, FALSE);
  }

}
