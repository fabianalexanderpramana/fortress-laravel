<?php

declare(strict_types=1);

namespace Fortress\Laravel\SessionGuard;

use Fortress\Laravel\SessionGuard\Session\LaravelSessionBindingStore;
use Illuminate\Http\Request;
use SessionGuard\FingerprintCollector;
use SessionGuard\FingerprintInput;
use SessionGuard\FingerprintMatcher;
use SessionGuard\SessionGuard;
use SessionGuard\SessionHijackException;

final class SessionGuardService
{
    /**
     * @throws SessionHijackException
     */
    public function verify(Request $request): void
    {
        if (!$this->enabled()) {
            return;
        }

        $store = $this->store($request);
        $input = $this->collect($request);
        $config = $this->config();

        if (!$store->has()) {
            if (config('session-guard.logout_if_missing_binding', true)) {
                $this->logFingerprint('binding_missing', $request, $input, $config);

                throw new SessionHijackException(
                    'binding_missing',
                    'Authenticated session has no client binding'
                );
            }

            return;
        }

        $stored = $store->get();
        $expectedHash = FingerprintMatcher::hash($input, $config['secret']);
        $matched = $stored !== null && hash_equals($stored['hash'], $expectedHash);

        $this->logFingerprint(
            $matched ? 'verify_match' : 'verify_mismatch',
            $request,
            $input,
            $config,
            $stored,
            $expectedHash
        );

        SessionGuard::verify($store, $input, $config);
    }

    public function bind(Request $request): void
    {
        if (!$this->enabled()) {
            return;
        }

        $input = $this->collect($request);
        $config = $this->config();

        SessionGuard::bind($this->store($request), $input, $config);

        $this->logFingerprint('bind', $request, $input, $config);
    }

    public function clear(Request $request): void
    {
        if (!$this->enabled() || !$request->hasSession()) {
            return;
        }

        SessionGuard::clear($this->store($request));
    }

    private function enabled(): bool
    {
        return (bool) config('session-guard.enabled', true);
    }

    private function store(Request $request): LaravelSessionBindingStore
    {
        if (!$request->hasSession()) {
            throw new \RuntimeException('Session Guard requires an active Laravel session');
        }

        return new LaravelSessionBindingStore(
            $request->session(),
            (string) config('session-guard.session_key', 'fortress_session_binding')
        );
    }

    private function collect(Request $request): FingerprintInput
    {
        $server = $request->server->all();
        $server['REMOTE_ADDR'] = $request->ip() ?? ($server['REMOTE_ADDR'] ?? '');

        return FingerprintCollector::fromServer($server, [
            'ipv4_prefix' => (int) config('session-guard.ipv4_prefix', 24),
            'ipv6_prefix' => (int) config('session-guard.ipv6_prefix', 48),
            'signals' => config('session-guard.signals', []),
        ]);
    }

    /**
     * @return array{
     *   secret: string,
     *   session_key?: string,
     *   ipv4_prefix?: int,
     *   ipv6_prefix?: int,
     *   signals?: array{user_agent?: bool, accept_language?: bool, ip_subnet?: bool}
     * }
     */
    private function config(): array
    {
        return [
            'secret' => (string) config('session-guard.secret', ''),
            'session_key' => (string) config('session-guard.session_key', 'fortress_session_binding'),
            'ipv4_prefix' => (int) config('session-guard.ipv4_prefix', 24),
            'ipv6_prefix' => (int) config('session-guard.ipv6_prefix', 48),
            'signals' => config('session-guard.signals', []),
        ];
    }

    /**
     * @param array{
     *   secret: string,
     *   session_key?: string,
     *   ipv4_prefix?: int,
     *   ipv6_prefix?: int,
     *   signals?: array{user_agent?: bool, accept_language?: bool, ip_subnet?: bool}
     * } $config
     * @param array{hash: string, version: int, bound_at: int}|null $stored
     */
    private function logFingerprint(
        string $event,
        Request $request,
        FingerprintInput $input,
        array $config,
        ?array $stored = null,
        ?string $hash = null
    ): void {
        $hash ??= FingerprintMatcher::hash($input, $config['secret']);

        SessionGuardLogger::write(
            $event,
            SessionGuardLogger::fingerprintContext(
                $request,
                $input->userAgent,
                $input->acceptLanguage,
                $input->ipSubnet,
                $input->payload(),
                $hash,
                $stored
            ),
            $request
        );
    }
}
