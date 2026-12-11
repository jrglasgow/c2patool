<?php

namespace Jrglasgow\C2paTool;

use Jrglasgow\C2paTool\Exceptions\RuntimeException;

/**
 * Read manifest JSON preferring the c2pa extension Reader, else CLI Tool.
 */
final class Readers {

  /**
   * @param string $path
   *   Absolute asset path.
   * @param \Jrglasgow\C2paTool\Tool|null $tool
   *   Required when the extension Reader is unavailable.
   *
   * @return string
   *   Manifest store JSON text.
   *
   * @throws \InvalidArgumentException
   *   When CLI fallback needs a Tool but none was provided.
   * @throws \Jrglasgow\C2paTool\Exceptions\RuntimeException
   *   When the CLI tool cannot read a claim.
   */
  public static function read(string $path, ?Tool $tool = NULL): string {
    if (Extension::readerAvailable()) {
      return \C2PA\Reader::read($path);
    }
    if ($tool === NULL) {
      throw new \InvalidArgumentException('Tool is required when the c2pa extension Reader is not loaded.');
    }
    $result = $tool->checkManifest($path);
    if ($result === FALSE || $result === NULL) {
      throw new RuntimeException('No claim found or unable to read manifest: ' . $path);
    }
    if (\is_string($result)) {
      return $result;
    }
    return \json_encode($result, \JSON_THROW_ON_ERROR);
  }

}
