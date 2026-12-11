<?php

namespace Jrglasgow\C2paTool\Contracts;

/**
 * Common sign entry point for CLI Signer and extension \C2PA\Signer backends.
 */
interface SignerInterface {

  /**
   * Sign and embed a manifest into an asset.
   *
   * @param string $source
   *   Source asset path.
   * @param string $destination
   *   Destination asset path.
   * @param string|array $manifest
   *   Manifest JSON string or array.
   * @param string|null $parent
   *   Optional parent asset path.
   *
   * @return bool
   *   TRUE on success.
   */
  public function sign(string $source, string $destination, string|array $manifest, ?string $parent = NULL): bool;

}
