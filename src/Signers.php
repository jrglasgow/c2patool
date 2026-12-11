<?php

namespace Jrglasgow\C2paTool;

/**
 * Invoke sign() across CLI and extension backends with normalized arguments.
 *
 * Extension \C2PA\Signer currently accepts a JSON string for the manifest;
 * CLI Signer accepts array|string and a string parent (use '' when none).
 */
final class Signers {

  /**
   * @param object $signer
   *   Jrglasgow\C2paTool\Signer or \C2PA\Signer (or subclass).
   * @param string $source
   *   Source asset path.
   * @param string $destination
   *   Destination asset path.
   * @param string|array $manifest
   *   Manifest definition.
   * @param string|null $parent
   *   Optional parent asset path.
   *
   * @return bool
   *   TRUE on success.
   */
  public static function sign(object $signer, string $source, string $destination, string|array $manifest, ?string $parent = NULL): bool {
    if ($signer instanceof Signer) {
      return $signer->sign($source, $destination, $manifest, $parent ?? '');
    }

    // Extension path (and future adapters): JSON string + nullable parent.
    $json = \is_string($manifest) ? $manifest : \json_encode($manifest, \JSON_THROW_ON_ERROR);
    return (bool) $signer->sign($source, $destination, $json, $parent);
  }

  /**
   * Whether $signer looks like an extension \C2PA\Signer instance.
   */
  public static function isExtensionSigner(object $signer): bool {
    return Extension::isAvailable()
      && \is_a($signer, \C2PA\Signer::class);
  }

}
