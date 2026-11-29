# Componenta Password

Small, independent contracts for password generation, validation, hashing, verification and rehash decisions. PHP 8.4 or newer. The core has no third-party runtime dependencies.

## Installation

```bash
composer require componenta/password
```

To use the optional zxcvbn estimator:

```bash
composer require bjeavons/zxcvbn-php:^1.4.2
```

## Public API

All types below are in `Componenta\Stdlib` unless indicated otherwise.

### PasswordGenerator

| Signature | Contract |
| --- | --- |
| `__construct(string $alphabet = self::ALPHANUMERIC)` | Takes 2–95 unique printable ASCII characters (space allowed). Rejects duplicate, non-ASCII or control characters. |
| `generate(int $length = 24): string` | Selects exactly 1–1024 characters independently and uniformly with PHP's secure random engine. Throws for unsupported lengths; native RNG failures propagate. |

`PasswordGeneratorInterface` exposes only `generate()`. The default alphabet has 62 letters and digits. Append the disjoint `PasswordGenerator::SYMBOLS` constant if special characters are wanted. Inclusion of every character class is not guaranteed.

```php
use Componenta\Stdlib\PasswordGenerator;

$generator = new PasswordGenerator(
    PasswordGenerator::ALPHANUMERIC . PasswordGenerator::SYMBOLS,
);
$password = $generator->generate(24);
```

The default alphabet and length provide approximately 143 bits of uniform random input; shorter lengths or restricted alphabets may be unsuitable. Choose a trusted generation length compatible with the application's policy and hashing algorithm. Generated passwords are not automatically validated or guaranteed to be absent from a blocklist. Do not log or expose them. For opaque tokens, use `componenta/random-token` instead.

### PasswordPolicy

| Constructor parameter | Default | Meaning |
| --- | --- | --- |
| `int $minLength` | 15 | Inclusive minimum Unicode code-point count. |
| `int $maxLength` | 128 | Inclusive maximum code-point count. |
| `int $maxBytes` | 512 | Inclusive maximum size in bytes. |
| `?PasswordStrength $minimumStrength` | null | Optional inclusive strength threshold. |

The immutable policy enforces 1 <= minLength <= maxLength <= 128 and maxLength <= maxBytes <= 512. Invalid configurations throw InvalidArgumentException. These upper bounds are library resource limits, not NIST-mandated values. For mandatory MFA, the application may set the minimum to 8. For bcrypt, explicitly configure maxLength and maxBytes to 72. Bcrypt cannot support 64 arbitrary Unicode code points; prefer Argon2id for new systems.

### PasswordValidator

| Signature | Contract |
| --- | --- |
| `__construct(PasswordBlocklistInterface $blocklist, PasswordPolicy $policy = new PasswordPolicy(), ?PasswordStrengthEstimatorInterface $estimator = null)` | Requires an explicit blocklist. A strength threshold requires an estimator. |
| `validate(string $password, array $context = []): PasswordValidationResult` | Checks a proposed password without transforming, truncating or retaining it. Returns the first rejection or an accepted result. |

The validator first validates the context (a list of at most 64 UTF-8 strings, at most 512 bytes each and 4096 bytes combined, no NUL; invalid context throws InvalidArgumentException). It then checks password byte length, NUL, UTF-8 validity, minimum and maximum code-point lengths, exact whole-password context and blocklist matches, and finally optional strength estimation. Rejected inputs do not reach later dependencies. Context is snapshotted by value before any dependency is called, including entries passed by reference. Context terms should include relevant service/user values and derivatives, never unrelated private information.

`PasswordValidationResult` exposes immutable `violations: list<PasswordViolation>` and `strength: ?PasswordStrength`. `isValid(): bool` is true only when the violation list is empty. The default validator returns at most one violation: `TooManyBytes`, `ContainsNullByte`, `InvalidEncoding`, `TooShort`, `TooLong`, `Blocklisted`, or `InsufficientStrength`. The strength is null if not evaluated. No raw password or context is included in the result.

```php
use Componenta\Stdlib\ArrayPasswordBlocklist;
use Componenta\Stdlib\PasswordPolicy;
use Componenta\Stdlib\PasswordStrength;
use Componenta\Stdlib\PasswordValidator;
use Componenta\Stdlib\ZxcvbnPasswordStrengthEstimator;

$validator = new PasswordValidator(
    blocklist: new ArrayPasswordBlocklist($knownForbiddenPasswords),
    policy: new PasswordPolicy(minimumStrength: PasswordStrength::Strong),
    estimator: new ZxcvbnPasswordStrengthEstimator(),
);
$result = $validator->validate($password, [$username, $email]);
```

The application must supply a maintained blocklist of common, expected and compromised passwords. A small example or empty list does not satisfy that requirement. The package does not ship a breach database or contact a remote service. Provider failures throw exceptions rather than accepting an unchecked password. Apply the policy when establishing or changing a password, not when verifying an existing login.

### PasswordCompositionValidator

For compatibility with existing character-composition policies only. Requires the optional PHP `mbstring` extension; the modern password validator, generator and hasher do not require it.

| Signature | Contract |
| --- | --- |
| `__construct(int $min = 8, int $flags = ...)` | Minimum length and bitmask of `REQUIRE_UPPER`, `REQUIRE_LOWER`, `REQUIRE_DIGIT`, `REQUIRE_SPECIAL` (all four by default). Unknown bits are ignored. |
| `validate(string $password): array` | Returns an ordered list of `PasswordCompositionViolation` enum values; an empty list means success. Reports all failures. Uses the current mbstring encoding for length, ASCII upper/lower letters and digits, and any non-ASCII-alphanumeric byte as special. |

This reproduces the existing Validation `password` rule, including accepting spaces or NUL as special characters. It is not a modern credential-acceptance policy and does not enforce a blocklist, maximum length, UTF-8 validity or hashing limits. For new passwords use `PasswordValidator` and an explicitly configured blocklist instead. No secret is returned in the result.

### Blocklists

| Signature | Contract |
| --- | --- |
| `PasswordBlocklistInterface::contains(string $password): bool` | Checks the entire password; false means a completed lookup with no match. |
| `ArrayPasswordBlocklist::__construct(iterable $passwords)` | Snapshots string entries and compares exact bytes; case-sensitive, no normalization or numeric coercion. |
| `CompositePasswordBlocklist::__construct(iterable $blocklists)` | Snapshots one or more sources, checks in insertion order, returns true as soon as any source matches. If no source matches and any fails, throws. |

Implementations may use local dictionaries or breach data. Implementations of the contract must raise `Exception\PasswordBlocklistExceptionInterface` for lookup failures and must not disclose passwords. The supplied composite and validator report sanitized `Exception\PasswordBlocklistException` failures without chaining secret-bearing exceptions.

### Strength estimation

| Signature | Contract |
| --- | --- |
| `PasswordStrengthEstimatorInterface::estimate(string $password, array $context = []): PasswordStrength` | Returns a heuristic guessability rating. |
| `ZxcvbnPasswordStrengthEstimator::__construct()` | Requires the optional bjeavons/zxcvbn-php package. |
| `ZxcvbnPasswordStrengthEstimator::estimate(string $password, array $context = []): PasswordStrength` | Uses zxcvbn score 0–4, accepts at most 128 Unicode code points and 512 bytes; invalid input throws. Non-empty input requires the supported runtime configuration described below. Empty password scores VeryWeak. |

`PasswordStrength` has five ordered integer-backed cases: VeryWeak (0), Weak (1), Medium (2), Strong (3), VeryStrong (4). The estimator creates a fresh upstream engine per call, because the upstream scorer retains its input in instance state. All catchable PHP diagnostics during upstream analysis (including suppressed warnings and deprecations) are treated as estimation failures without forwarding potentially secret-bearing messages; the caller's error handler is restored on both success and failure. The adapter returns only the enum, not the original password, matches or feedback. Errors are sanitized as `Exception\PasswordStrengthEstimationException`. Estimator implementations declare `Exception\PasswordStrengthEstimationExceptionInterface` for estimation failures.

The optional estimator requires UTF-8 mbstring internal encoding, an encoding detection order containing only ASCII and/or UTF-8, and PCRE limits from the PHP defaults (`pcre.backtrack_limit=1000000`, `pcre.recursion_limit=100000`) up to 4294967295 (inclusive). Larger values can be truncated by PCRE2's 32-bit limit setters. The upstream reverse dictionary matcher auto-detects encoding and some matchers treat a regex error as no match. These conservative preconditions reject incompatible configurations rather than modifying application settings or risking incomplete analysis. They do not guarantee that every upstream regex operation will succeed. Native generation, validation and hashing do not require these settings.

Scores are approximate, depend on language/dictionaries and attacker assumptions, and cannot prove a password is safe. For multilingual applications use appropriate dictionaries. Estimation can be computationally expensive; rate-limit requests and measure worst-case inputs. No silent truncation or fallback scoring is performed.

### Hashing and verification

| Signature | Contract |
| --- | --- |
| `PasswordHasherInterface::hash(string $password): string` | Creates a hash of the exact password. |
| `PasswordVerifierInterface::verify(string $password, string $hash): bool` | Verifies the exact password against the stored hash. |
| `PasswordRehashDeciderInterface::needsRehash(string $hash): bool` | Determines whether the hash needs replacement. |
| `PasswordHasher::__construct(string $algorithm = PASSWORD_BCRYPT, array $options = [])` | Validates supported algorithm and options; snapshots configuration. |
| `PasswordHasher::withAlgorithm(string $algorithm): self` | Returns a new immutable instance; changing algorithm resets options. |
| `PasswordHasher::withOptions(array $options): self` | Returns a new immutable instance with the requested options. |

`PasswordHasher` implements all three hashing-related interfaces and exposes readonly algorithm and options. It uses PHP's native password API. Argon2id is preferred for new deployments where available; bcrypt remains the explicit default for compatibility. Bcrypt passwords longer than 72 bytes or containing NUL are rejected by hashing and verification, not truncated. Verification supports native password algorithms and historical bcrypt variants ($2a$, $2b$, $2x$, $2y$). Unknown legacy crypt() hashes (including DES and MD5/SHA-crypt) and stored hashes containing NUL are rejected; migrate such credentials through a trusted reset flow. Use a trusted reset flow for existing incompatible passwords. Argon2 bounds account for effective default options; the sodium provider does not accept explicit threads and requires a time cost of at least 3 for Argon2i (Argon2id permits 1). Native alphabet validation, UTF-8 validation and bcrypt format recognition do not depend on PCRE settings. Operational resource limits still apply. The rehash decision compares algorithm and options; it does not validate a hash or replace verification.

Neither validation nor hashing performs Unicode normalization. If the application uses NFC, normalize consistently before validation, hashing and later verification, and plan migration for existing credentials. Never normalize only at validation. All secret arguments in the supplied public methods are marked SensitiveParameter; callers and custom implementations must also avoid logging secrets.

## Development

```bash
composer install
composer check
```

The Pest suite includes the real optional estimator as a development dependency. For security guidance see [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) and [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). A library alone does not make an authentication system compliant.
