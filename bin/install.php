#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * One-command FORTRESS installer for Laravel apps.
 *
 * Usage (from Laravel project root):
 *   php fortress/bin/install.php
 */

const FORTRESS_PACKAGE = 'fortress/laravel';
const FORTRESS_PATH_REPO = 'fortress/laravel';

main($argv);

function main(array $argv): void
{
    $appRoot = detectAppRoot($argv);
    $fortressRoot = dirname(__DIR__);

    echo "FORTRESS installer\n";
    echo "  App root: {$appRoot}\n";
    echo "  Fortress: {$fortressRoot}\n\n";

    assertLaravelApp($appRoot, $fortressRoot);
    patchComposerJson($appRoot);
    runComposer($appRoot);
    runArtisanInstall($appRoot);

    echo "\nFORTRESS setup complete.\n";
}

function detectAppRoot(array $argv): string
{
    foreach ($argv as $arg) {
        if (str_starts_with($arg, '--app=')) {
            return rtrim(substr($arg, 6), '/\\');
        }
    }

    $fromScript = dirname(__DIR__, 2);

    if (is_file($fromScript . DIRECTORY_SEPARATOR . 'artisan')) {
        return realpath($fromScript) ?: $fromScript;
    }

    $cwd = getcwd() ?: '.';

    if (is_file($cwd . DIRECTORY_SEPARATOR . 'artisan')) {
        return realpath($cwd) ?: $cwd;
    }

    fail('Could not detect Laravel app root. Run from your Laravel project or pass --app=/path/to/laravel');
}

function assertLaravelApp(string $appRoot, string $fortressRoot): void
{
    if (! is_file($appRoot . DIRECTORY_SEPARATOR . 'artisan')) {
        fail('artisan not found. Place the fortress/ folder in your Laravel project root.');
    }

    if (! is_file($appRoot . DIRECTORY_SEPARATOR . 'composer.json')) {
        fail('composer.json not found in Laravel project root.');
    }

    $packageDir = $appRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, FORTRESS_PATH_REPO);

    if (! is_dir($packageDir)) {
        fail('Expected package at ' . FORTRESS_PATH_REPO . ' relative to the Laravel root.');
    }

    if (realpath(dirname($fortressRoot)) !== realpath($appRoot)) {
        fail('fortress/ must live directly inside the Laravel project root.');
    }
}

function patchComposerJson(string $appRoot): void
{
    $composerFile = $appRoot . DIRECTORY_SEPARATOR . 'composer.json';
    /** @var array<string, mixed> $data */
    $data = json_decode((string) file_get_contents($composerFile), true, 512, JSON_THROW_ON_ERROR);

    $data['repositories'] ??= [];
    $data['repositories'] = array_values((array) $data['repositories']);

    $hasRepo = false;
    foreach ($data['repositories'] as $repository) {
        if (! is_array($repository)) {
            continue;
        }

        if (($repository['type'] ?? null) === 'path' && ($repository['url'] ?? null) === FORTRESS_PATH_REPO) {
            $hasRepo = true;
            break;
        }
    }

    if (! $hasRepo) {
        $data['repositories'][] = [
            'type' => 'path',
            'url' => FORTRESS_PATH_REPO,
            'options' => ['symlink' => true],
        ];
        echo "Added path repository for " . FORTRESS_PATH_REPO . ".\n";
    }

    $data['require'] ??= [];
    $data['require'][FORTRESS_PACKAGE] = '@dev';
    echo "Ensured composer require " . FORTRESS_PACKAGE . ":@dev.\n";

    file_put_contents(
        $composerFile,
        json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL
    );
}

function runComposer(string $appRoot): void
{
    $composer = detectComposerBinary();
    $command = escapeshellarg($composer) . ' update ' . escapeshellarg(FORTRESS_PACKAGE) . ' --no-interaction';

    echo "\nRunning: {$command}\n\n";

    $exitCode = runProcess($command, $appRoot);

    if ($exitCode !== 0) {
        fail('composer update failed with exit code ' . $exitCode);
    }
}

function runArtisanInstall(string $appRoot): void
{
    $php = (new PhpExecutableFinder())->find(false) ?: PHP_BINARY;
    $command = escapeshellarg($php) . ' artisan fortress:install --force';

    echo "\nRunning: {$command}\n\n";

    $exitCode = runProcess($command, $appRoot);

    if ($exitCode !== 0) {
        fail('php artisan fortress:install failed with exit code ' . $exitCode);
    }
}

function detectComposerBinary(): string
{
    if ($global = getenv('COMPOSER_BINARY')) {
        return $global;
    }

    foreach (['composer', 'composer.phar'] as $candidate) {
        $path = trim((string) shell_exec(
            stripos(PHP_OS_FAMILY, 'Windows') !== false
                ? 'where ' . $candidate . ' 2>nul'
                : 'command -v ' . $candidate . ' 2>/dev/null'
        ));

        if ($path !== '') {
            return explode("\n", $path)[0];
        }
    }

    return 'composer';
}

function runProcess(string $command, string $cwd): int
{
    if (function_exists('proc_open')) {
        $descriptors = [
            0 => STDIN,
            1 => STDOUT,
            2 => STDERR,
        ];

        $process = proc_open($command, $descriptors, $pipes, $cwd);

        if (is_resource($process)) {
            $exitCode = proc_close($process);

            return (int) $exitCode;
        }
    }

    passthru($command, $exitCode);

    return (int) $exitCode;
}

function fail(string $message): never
{
    fwrite(STDERR, "Error: {$message}\n");
    exit(1);
}

/**
 * Minimal PHP executable finder (mirrors Symfony Process helper).
 */
final class PhpExecutableFinder
{
    public function find(bool $includeArgs = true): string|false
    {
        if ($includeArgs && $args = getenv('PHP_BINARY_ARGS')) {
            return PHP_BINARY . ' ' . $args;
        }

        if ($binary = getenv('PHP_BINARY')) {
            return $binary;
        }

        return PHP_BINARY;
    }
}
