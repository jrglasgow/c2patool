<?php

namespace Jrglasgow\C2paTool;

use Jrglasgow\C2paTool\Contracts\ReaderInterface;

/**
 * Read C2PA manifests — prefers the c2pa PHP extension, else c2patool CLI.
 */
class Reader implements ReaderInterface {

  /**
   * Optional Tool for CLI fallback.
   */
  protected ?Tool $tool;

  /**
   * @param \Jrglasgow\C2paTool\Tool|null $tool
   *   Required when the extension Reader is not available.
   */
  public function __construct(?Tool $tool = NULL) {
    $this->tool = $tool;
  }

  /**
   * {@inheritdoc}
   */
  public function read(string $path): string {
    return Readers::read($path, $this->tool);
  }

  /**
   * Static convenience matching \C2PA\Reader::read when possible.
   *
   * @param string $path
   *   Asset path.
   * @param \Jrglasgow\C2paTool\Tool|null $tool
   *   CLI Tool when extension is unavailable.
   */
  public static function readFile(string $path, ?Tool $tool = NULL): string {
    return Readers::read($path, $tool);
  }

}
