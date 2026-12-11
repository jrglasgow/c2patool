<?php

namespace Jrglasgow\C2paTool\Contracts;

/**
 * Read a C2PA manifest store from an asset.
 */
interface ReaderInterface {

  /**
   * @param string $path
   *   Absolute path to an asset that may contain C2PA data.
   *
   * @return string
   *   Manifest store as JSON text.
   */
  public function read(string $path): string;

}
