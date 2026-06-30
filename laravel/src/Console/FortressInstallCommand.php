<?php

declare(strict_types=1);

namespace Fortress\Laravel\Console;

use Fortress\Laravel\Support\CsrfExceptionPatcher;
use Fortress\Laravel\Support\EnvConfigurator;
use Illuminate\Console\Command;

final class FortressInstallCommand extends Command
{
    protected $signature = 'fortress:install
                            {--force : Overwrite published config and assets}';

    protected $description = 'Publish FORTRESS config/assets, patch CSRF exceptions, and write default .env values';

    public function handle(): int
    {
        $this->components->info('Installing FORTRESS...');

        $force = (bool) $this->option('force');

        $this->call('vendor:publish', array_filter([
            '--tag' => 'fortress-config',
            '--force' => $force ?: null,
        ]));

        $this->call('vendor:publish', array_filter([
            '--tag' => 'fortress-assets',
            '--force' => $force ?: null,
        ]));

        if (CsrfExceptionPatcher::apply(base_path())) {
            $this->components->info('CSRF exception added for fortress/secure-form/*.');
        } else {
            $this->components->warn(
                'Could not patch CSRF automatically. Add fortress/secure-form/* to your CSRF exceptions manually.'
            );
        }

        EnvConfigurator::apply(
            base_path('.env'),
            EnvConfigurator::defaultVariables((string) env('APP_ENV', 'local'))
        );
        $this->components->info('Default FORTRESS variables written to .env.');

        $this->newLine();
        $this->components->info('FORTRESS installed successfully.');
        $this->line('  - Config: config/access-guard.php, config/secure-form.php, config/session-guard.php');
        $this->line('  - Assets: public/vendor/fortress/secure-form/');
        $this->line('  - Next: map roles in access-guard.php and use <secure-form> on protected POST routes.');

        return self::SUCCESS;
    }
}
