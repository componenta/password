# Componenta Password

Независимые контракты генерации, проверки надёжности, хеширования, проверки хеша и определения необходимости повторного хеширования паролей. PHP 8.4 и выше. Основной функционал не требует сторонних библиотек.

## Установка

```bash
composer require componenta/password
```

Для необязательной оценки надёжности с помощью zxcvbn:

```bash
composer require bjeavons/zxcvbn-php:^1.4.2
```

## Публичный интерфейс

Все перечисленные типы находятся в пространстве имён `Componenta\Stdlib`, если не указано иное.

### PasswordGenerator

| Сигнатура | Назначение |
| --- | --- |
| `__construct(string $alphabet = self::ALPHANUMERIC)` | Алфавит из 2–95 уникальных печатных символов ASCII, включая пробел. Дубликаты и недопустимые символы отклоняются. |
| `generate(int $length = 24): string` | Равномерный независимый выбор 1–1024 символов посредством криптографически стойкого генератора PHP. Ошибки источника случайности не подавляются. |

`PasswordGeneratorInterface` содержит только метод `generate()`. Алфавит по умолчанию — 62 латинские буквы и цифры. Для специальных символов можно добавить непересекающийся набор `PasswordGenerator::SYMBOLS`. Наличие всех классов символов не гарантируется.

```php
use Componenta\Stdlib\PasswordGenerator;

$generator = new PasswordGenerator(
    PasswordGenerator::ALPHANUMERIC . PasswordGenerator::SYMBOLS,
);
$password = $generator->generate(24);
```

Алфавит и длина по умолчанию дают около 143 бит случайности. Сокращение длины или алфавита снижает стойкость. Выбирайте длину из доверенной конфигурации с учётом политики и алгоритма хеширования. Генератор не выполняет проверку по списку запрещённых паролей. Не записывайте сгенерированные пароли в журналы. Для непрозрачных токенов предназначен `componenta/random-token`.

### PasswordPolicy

| Параметр конструктора | По умолчанию | Назначение |
| --- | --- | --- |
| `int $minLength` | 15 | Минимальная длина в кодовых точках Unicode, включительно. |
| `int $maxLength` | 128 | Максимальная длина в кодовых точках Unicode, включительно. |
| `int $maxBytes` | 512 | Максимальная длина исходной строки в байтах, включительно. |
| `?PasswordStrength $minimumStrength` | null | Необязательная минимальная оценка надёжности, включительно. |

Объект неизменяем. Допустимо 1 <= minLength <= maxLength <= 128 и maxLength <= maxBytes <= 512. Некорректная конфигурация вызывает InvalidArgumentException. Верхние границы — ограничения ресурсов библиотеки, а не требования NIST. При обязательной многофакторной аутентификации приложение может установить минимум 8. Для bcrypt необходимо явно установить maxLength и maxBytes равными 72. Bcrypt не поддерживает 64 произвольные кодовые точки Unicode; для новых систем предпочтителен Argon2id.

### PasswordValidator

| Сигнатура | Назначение |
| --- | --- |
| `__construct(PasswordBlocklistInterface $blocklist, PasswordPolicy $policy = new PasswordPolicy(), ?PasswordStrengthEstimatorInterface $estimator = null)` | Требует явно заданный список запрещённых паролей. Если задан порог надёжности, необходим оценщик. |
| `validate(string $password, array $context = []): PasswordValidationResult` | Проверяет пароль без преобразования, обрезания и сохранения. Возвращает первую причину отказа либо успешный результат. |

Сначала проверяется контекст: список не более чем из 64 строк UTF-8, не более 512 байт на строку и 4096 байт суммарно, без NUL. Некорректный контекст вызывает InvalidArgumentException. Затем проверяются размер пароля в байтах, отсутствие NUL, корректность UTF-8, минимальная и максимальная длина в кодовых точках, точное совпадение целого пароля с контекстом и запрещённым списком, после чего выполняется необязательная оценка надёжности. При отказе следующие зависимости не вызываются. Контекст копируется по значению до вызова зависимостей, включая элементы, переданные по ссылке. Передавайте относящиеся к пользователю и службе варианты и производные, а не посторонние личные сведения.

Неизменяемый `PasswordValidationResult` содержит `violations: list<PasswordViolation>` и `strength: ?PasswordStrength`. Метод `isValid(): bool` возвращает true только при пустом списке нарушений. Стандартная реализация возвращает не более одного нарушения: `TooManyBytes`, `ContainsNullByte`, `InvalidEncoding`, `TooShort`, `TooLong`, `Blocklisted` или `InsufficientStrength`. Если оценка не проводилась, strength равен null. Исходный пароль и контекст в результат не входят.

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

Приложение должно предоставлять актуальный список распространённых, ожидаемых и скомпрометированных паролей. Пустой список или небольшой учебный пример не обеспечивают полноценную проверку. Библиотека не содержит базы утечек и не обращается к внешним службам. Сбой источника приводит к исключению, а не к принятию непроверенного пароля. Применяйте политику при установке и изменении пароля, но не при проверке существующего пароля во время входа.

### Списки запрещённых паролей

| Сигнатура | Назначение |
| --- | --- |
| `PasswordBlocklistInterface::contains(string $password): bool` | Проверяет пароль целиком. false означает завершённую проверку без совпадения. |
| `ArrayPasswordBlocklist::__construct(iterable $passwords)` | Копирует строки и сравнивает их побайтово, с учётом регистра, без нормализации и приведения чисел. |
| `CompositePasswordBlocklist::__construct(iterable $blocklists)` | Принимает один или несколько источников, проверяет в порядке передачи. Возвращает true при первом совпадении. Если совпадений нет и хотя бы один источник недоступен, выбрасывает исключение. |

Пользовательские реализации могут использовать словари и базы утечек. При сбое проверка должна выбрасывать исключение, реализующее `Exception\PasswordBlocklistExceptionInterface`, не раскрывая пароль. Стандартные составной список и валидатор сообщают об ошибке посредством `Exception\PasswordBlocklistException` без присоединения потенциально раскрывающего секреты исходного исключения.

### Оценка надёжности

| Сигнатура | Назначение |
| --- | --- |
| `PasswordStrengthEstimatorInterface::estimate(string $password, array $context = []): PasswordStrength` | Возвращает эвристическую оценку устойчивости к угадыванию. |
| `ZxcvbnPasswordStrengthEstimator::__construct()` | Требует необязательный пакет bjeavons/zxcvbn-php. |
| `ZxcvbnPasswordStrengthEstimator::estimate(string $password, array $context = []): PasswordStrength` | Использует оценки zxcvbn от 0 до 4. Требует кодировку UTF-8 для mbstring, принимает не более 128 кодовых точек и 512 байт. Некорректный ввод вызывает исключение; пустой пароль получает VeryWeak. |

Перечисление `PasswordStrength` содержит пять упорядоченных значений: VeryWeak (0), Weak (1), Medium (2), Strong (3), VeryStrong (4). Для каждого вызова создаётся новый экземпляр zxcvbn, так как его внутренний оценщик хранит исходный пароль. Предупреждения и уведомления PHP при анализе считаются ошибкой оценки; обработчик ошибок вызывающего кода восстанавливается даже при сбое. Возвращается только оценка, без пароля, совпадений и рекомендаций исходной библиотеки. Сбой сообщает `Exception\PasswordStrengthEstimationException`. Контракт оценщика предусматривает `Exception\PasswordStrengthEstimationExceptionInterface` для ошибок выполнения.

Оценки приблизительны, зависят от языка, словарей и предполагаемых возможностей атакующего. Для многоязычных приложений нужны подходящие словари. Анализ может требовать значительных ресурсов; ограничивайте частоту запросов и проверяйте производительность на предельных входных данных. Обрезание входа и подмена алгоритма оценки не допускаются.

### Хеширование и проверка

| Сигнатура | Назначение |
| --- | --- |
| `PasswordHasherInterface::hash(string $password): string` | Создаёт хеш исходного пароля. |
| `PasswordVerifierInterface::verify(string $password, string $hash): bool` | Проверяет исходный пароль по сохранённому хешу. |
| `PasswordRehashDeciderInterface::needsRehash(string $hash): bool` | Определяет необходимость обновления хеша. |
| `PasswordHasher::__construct(string $algorithm = PASSWORD_BCRYPT, array $options = [])` | Проверяет алгоритм и параметры, копирует конфигурацию. |
| `PasswordHasher::withAlgorithm(string $algorithm): self` | Создаёт новый неизменяемый экземпляр; при смене алгоритма параметры сбрасываются. |
| `PasswordHasher::withOptions(array $options): self` | Создаёт новый неизменяемый экземпляр с заданными параметрами. |

`PasswordHasher` реализует все три контракта и предоставляет неизменяемые свойства algorithm и options. Используется штатный механизм PHP. Для новых систем рекомендуется Argon2id при наличии поддержки; bcrypt остаётся по умолчанию ради совместимости. Пароли длиннее 72 байт или содержащие NUL отклоняются при хешировании и проверке bcrypt без обрезания. Для ранее созданных несовместимых хешей требуется безопасный сброс пароля. Ограничения параметров Argon2 проверяются с учётом значений по умолчанию; реализация на базе sodium не поддерживает явный параметр threads. Ограничения ресурсов окружения сохраняются.

Проверка политики и хеширование не нормализуют Unicode. Если приложение использует NFC, применяйте нормализацию согласованно перед проверкой политики, хешированием и последующей проверкой хеша; предусмотрите переход для существующих учётных данных. Нельзя нормализовать только при проверке политики. Секретные аргументы публичных методов помечены SensitiveParameter; вызывающий код и пользовательские реализации также не должны раскрывать секреты.

## Разработка

```bash
composer install
composer check
```

Набор тестов Pest использует настоящий zxcvbn как зависимость разработки. Рекомендации: [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) и [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Одна библиотека не обеспечивает соответствие системы аутентификации всем требованиям стандартов.
