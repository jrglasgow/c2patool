<?php

namespace Jrglasgow\C2paTool;

use Jrglasgow\C2paTool\Exceptions\CertificateValidationException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Creates a local-cert Signer preferring the c2pa extension when loaded.
 *
 * Drupal (and other apps) may still wrap/replace the result (e.g. KMS child).
 * Callers that need the CLI Tool event hook should build the CLI path
 * themselves when Extension::isAvailable() is FALSE — or pass a pre-built Tool.
 */
final class SignerFactory {

  /**
   * Prefer extension \C2PA\Signer (or subclass); else CLI Signer.
   *
   * @param string $cert_path
   *   PEM certificate path (or ENVIRONMENT_VARIABLE for CLI).
   * @param string $key_path
   *   Private key path (may be empty when a subclass supplies crypto).
   * @param \stdClass|null $cert_details
   *   Optional pre-validated cert metadata (Drupal passes this).
   * @param \Jrglasgow\C2paTool\Tool|null $tool
   *   Required for CLI fallback; ignored when extension is used.
   * @param string|null $algorithm
   *   C2PA alg (es256, …). Applied on the extension path when non-empty.
   * @param string|null $extension_class
   *   Class extending \C2PA\Signer (e.g. Drupal ExtensionSigner). Defaults to
   *   \C2PA\Signer when the extension is available.
   * @param callable|null $configure_extension
   *   Optional callback(object $signer): void after construction/config.
   *
   * @return object
   *   \C2PA\Signer subclass or Jrglasgow\C2paTool\Signer.
   *
   * @throws \Jrglasgow\C2paTool\Exceptions\CertificateValidationException
   *   On CLI path when cert validation fails.
   * @throws \InvalidArgumentException
   *   When CLI path is selected but $tool is missing, or extension class is bad.
   */
  public static function createLocal(
    string $cert_path,
    string $key_path = '',
    ?\stdClass $cert_details = NULL,
    ?Tool $tool = NULL,
    ?string $algorithm = NULL,
    ?string $extension_class = NULL,
    ?callable $configure_extension = NULL,
  ): object {
    if (Extension::isAvailable()) {
      $class = $extension_class ?: \C2PA\Signer::class;
      if (!\is_a($class, \C2PA\Signer::class, TRUE)) {
        throw new \InvalidArgumentException("$class must extend \\C2PA\\Signer");
      }
      /** @var \C2PA\Signer $signer */
      $signer = new $class();
      $signer->setCertificate($cert_path);
      if ($key_path !== '' && $key_path !== 'ENVIRONMENT_VARIABLE' && \is_readable($key_path)) {
        $signer->setKey($key_path);
      }
      if ($algorithm) {
        $signer->setAlgorithm($algorithm);
      }
      if ($configure_extension) {
        $configure_extension($signer);
      }
      return $signer;
    }

    if ($tool === NULL) {
      throw new \InvalidArgumentException('Tool is required when the c2pa extension is not loaded.');
    }
    return new Signer($tool, $cert_path, $key_path, $cert_details);
  }

  /**
   * Build a CLI Tool with an optional logger (convenience for non-Drupal).
   */
  public static function createTool(?LoggerInterface $logger = NULL): Tool {
    return new Tool($logger ?? new NullLogger());
  }

}
