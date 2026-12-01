<?php

namespace Webilia\Connect\WordPress;

use PHPUnit\Framework\TestCase;
use Webilia\Connect\Client;
use Webilia\Connect\Contracts\HttpClient;
use Webilia\Connect\Exception\RequestException;
use Webilia\Connect\Exception\TransientException;

class WordPressStorageTest extends TestCase
{
    protected function setUp(): void
    {
        WordPressTestState::$options = [];
        WordPressTestState::$transients = [];
        WordPressTestState::$salt = 'initial';
    }

    public function test_authorization_cache_is_a_transient(): void
    {
        $storage = new WordPressStorage();
        $storage->saveAuthorization('key', ['allowed' => true, 'cache_until' => time() + 60]);

        $this->assertSame(['allowed' => true, 'cache_until' => WordPressTestState::$transients['webilia_connect_authorization_'.md5('key')]['value']['cache_until']], $storage->authorization('key'));
        $this->assertArrayNotHasKey('webilia_connect_authorization_'.md5('key'), WordPressTestState::$options);
    }

    public function test_expired_authorization_is_not_persisted(): void
    {
        $storage = new WordPressStorage();
        $storage->saveAuthorization('key', ['allowed' => true, 'cache_until' => time()]);

        $this->assertNull($storage->authorization('key'));
    }

    public function test_pending_request_is_stored_as_a_durable_option(): void
    {
        $storage = new WordPressStorage();
        $pending = ['state' => 'state', 'verifier' => 'verifier', 'expires_at' => time() + 60];
        $option = 'webilia_connect_pending_requests';
        $storage->savePending($pending);

        $this->assertSame($pending, $storage->pending('state'));
        $this->assertArrayHasKey($option, WordPressTestState::$options);
        $this->assertArrayNotHasKey($option, WordPressTestState::$transients);
        $this->assertArrayNotHasKey('webilia_connect_pending_requests_lock', WordPressTestState::$options);
    }

    public function test_saving_a_pending_request_cleans_expired_requests(): void
    {
        WordPressTestState::$options['webilia_connect_pending_requests'] = [
            'expired' => ['state' => 'expired', 'expires_at' => time() - 1],
        ];
        $storage = new WordPressStorage();
        $storage->savePending(['state' => 'active', 'verifier' => 'verifier', 'expires_at' => time() + 60]);

        $this->assertArrayNotHasKey('expired', WordPressTestState::$options['webilia_connect_pending_requests']);
        $this->assertSame('active', WordPressTestState::$options['webilia_connect_pending_requests']['active']['state']);
    }

    public function test_connection_remains_readable_after_authentication_salt_rotation(): void
    {
        $storage = new WordPressStorage();
        $connection = ['connection_id' => 1, 'credential' => 'wcx_test', 'site_url' => 'https://example.test', 'status' => 'active'];
        $storage->saveConnection($connection);
        WordPressTestState::$salt = 'rotated';

        $this->assertSame($connection, $storage->connection());
        $this->assertArrayNotHasKey('webilia_connect_encryption_key', WordPressTestState::$options);
    }

    public function test_custom_api_storage_is_independent_of_the_shared_production_storage(): void
    {
        $shared = new WordPressStorage();
        $custom = new WordPressStorage('https://connect.example.test');
        $other = new WordPressStorage('https://other.example.test');
        $production = ['connection_id' => 1, 'credential' => 'wcx_production'];
        $sandbox = ['connection_id' => 1, 'credential' => 'wcx_custom'];
        $shared->saveConnection($production);

        $this->assertNull($custom->connection());
        $this->assertFalse($custom->saveConnectionIfCurrent($sandbox, 'wcx_production', null));
        $this->assertTrue($custom->saveConnectionIfCurrent($sandbox, null, null));
        $this->assertSame($sandbox, (new WordPressStorage('https://connect.example.test'))->connection());
        $this->assertNull($other->connection());

        $pending = ['state' => 'same', 'verifier' => 'custom', 'expires_at' => time() + 60];
        $custom->savePending($pending);
        $custom->saveAuthorization('same', ['allowed' => true, 'cache_until' => time() + 60]);
        $this->assertSame($pending, $custom->pending('same'));
        $this->assertNull($shared->pending('same'));
        $this->assertNull($other->pending('same'));
        $this->assertTrue($custom->authorization('same')['allowed']);
        $this->assertNull($shared->authorization('same'));
        $this->assertNull($other->authorization('same'));

        $this->assertTrue($custom->forgetConnectionWithCredential('wcx_custom'));
        $this->assertSame($production, $shared->connection());
    }

    public function test_equivalent_api_base_urls_share_storage(): void
    {
        $storage = new WordPressStorage('https://connect.example.test/Sandbox');
        $equivalent = new WordPressStorage('HTTPS://CONNECT.EXAMPLE.TEST:443/Sandbox/');
        $connection = ['connection_id' => 1, 'credential' => 'wcx_custom'];
        $pending = ['state' => 'same', 'verifier' => 'local', 'expires_at' => time() + 60];
        $grant = ['allowed' => true, 'cache_until' => time() + 60];

        $storage->saveConnection($connection);
        $storage->savePending($pending);
        $storage->saveAuthorization('same', $grant);

        $this->assertSame($connection, $equivalent->connection());
        $this->assertSame($pending, $equivalent->pending('same'));
        $this->assertSame($grant, $equivalent->authorization('same'));
        $this->assertNull((new WordPressStorage('https://connect.example.test/sandbox'))->connection());
        $this->assertNull((new WordPressStorage('https://connect.example.test:8443/Sandbox'))->connection());
    }

    public function test_connection_snapshot_reads_the_persisted_encrypted_option_through_a_stale_cache(): void
    {
        $storage = new WordPressStorage();
        $option = 'webilia_connect_connection';
        $old = ['connection_id' => 1, 'credential' => 'wcx_old', 'connection_revision' => 'old'];
        $new = ['connection_id' => 2, 'credential' => 'wcx_new', 'connection_revision' => 'new'];
        $storage->saveConnection($old);
        $cached = WordPressTestState::$options[$option];
        $storage->saveConnection($new);
        $persisted = WordPressTestState::$options[$option];
        WordPressTestState::$options[$option] = $cached;

        $GLOBALS['wpdb'] = new class($persisted) {
            public string $options = 'wp_options';
            public ?string $value;
            public function __construct(string $value) { $this->value = $value; }
            public function prepare(string $query, string $option): string { return $query; }
            public function get_var(string $query): ?string { return $this->value; }
        };
        try {
            $this->assertSame($old, $storage->connection());
            $this->assertSame(['connection' => $new, 'option_name' => $option, 'fingerprint' => hash('sha256', $persisted)], $storage->connectionSnapshot());
            $this->assertSame($cached, WordPressTestState::$options[$option]);
            $GLOBALS['wpdb']->value = null;
            $this->assertNull($storage->connectionSnapshot());
            $this->assertSame($old, $storage->connection());
        } finally {
            unset($GLOBALS['wpdb']);
        }
    }

    public function test_conditional_connection_write_and_delete_require_the_current_credential(): void
    {
        $storage = new WordPressStorage();
        $connection = ['connection_id' => 1, 'credential' => 'wcx_test', 'site_url' => 'https://example.test', 'status' => 'active'];
        $replacement = ['connection_id' => 2, 'credential' => 'wcx_new', 'site_url' => 'https://example.test', 'status' => 'active'];
        $storage->saveConnection($connection);

        $this->assertFalse($storage->saveConnectionIfCurrent($replacement, 'wcx_other', null));
        $this->assertTrue($storage->saveConnectionIfCurrent($replacement, 'wcx_test', null));
        $this->assertFalse($storage->forgetConnectionIfCurrent('wcx_test', null));
        $this->assertTrue($storage->forgetConnectionIfCurrent('wcx_new', null));
        $this->assertNull($storage->connection());
        $this->assertArrayNotHasKey('webilia_connect_connection_lock', WordPressTestState::$options);
    }
}

class WordPressHttpClientTest extends TestCase
{
    protected function setUp(): void
    {
        WordPressTestState::$httpResponse = ['status' => 200, 'body' => '{}'];
    }

    public function test_callers_can_keep_connect_requests_on_the_configured_api_endpoint(): void
    {
        $api = 'https://connect.example.test';
        $http = new WordPressHttpClient(false);
        $http->post($api.'/v1/connect/exchanges', ['code' => 'example']);
        $this->assertSame(0, WordPressTestState::$httpArgs['redirection']);
        $http->get($api.'/v1/connect/status', [], ['Authorization' => 'Bearer example']);
        $this->assertSame(0, WordPressTestState::$httpArgs['redirection']);
        (new WordPressHttpClient())->post($api.'/v1/connect/exchanges', []);
        $this->assertArrayNotHasKey('redirection', WordPressTestState::$httpArgs);
    }

    public function test_empty_successful_response_returns_an_empty_payload(): void
    {
        WordPressTestState::$httpResponse = ['status' => 204, 'body' => ''];

        $payload = (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/disconnect', []);

        $this->assertSame([], $payload);
    }

    public function test_rate_limit_and_server_errors_are_transient(): void
    {
        foreach ([429, 503] as $status) {
            WordPressTestState::$httpResponse = ['status' => $status, 'body' => '{"message":"Try later"}'];

            try {
                (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/status', []);
                $this->fail('Expected a transient failure.');
            } catch (TransientException $exception) {
                $this->assertSame('Try later', $exception->getMessage());
            }
        }
    }

    public function test_unauthorized_status_is_a_permanent_request_error(): void
    {
        WordPressTestState::$httpResponse = ['status' => 401, 'body' => '{"message":"Revoked"}'];

        $this->expectException(RequestException::class);
        $this->expectExceptionCode(401);
        (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/status', []);
    }

    public function test_network_error_is_transient(): void
    {
        WordPressTestState::$httpResponse = new TestHttpError('Connection timed out');

        $this->expectException(TransientException::class);
        $this->expectExceptionMessage('Connection timed out');
        (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/status', []);
    }

    public function test_non_json_forbidden_response_is_transient(): void
    {
        WordPressTestState::$httpResponse = ['status' => 403, 'body' => 'Forbidden'];

        $this->expectException(TransientException::class);
        (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/status', []);
    }

    public function test_json_application_forbidden_response_remains_permanent(): void
    {
        WordPressTestState::$httpResponse = ['status' => 403, 'body' => '{"message":"Product forbidden"}'];

        $this->expectException(RequestException::class);
        $this->expectExceptionCode(403);
        (new WordPressHttpClient())->post('https://api.webilia.test/v1/connect/integrations/product/updates', []);
    }
}

class ConnectionStatusTest extends TestCase
{
    protected function setUp(): void
    {
        WordPressTestState::$transients = [];
    }

    public function test_successful_status_is_cached_across_requests(): void
    {
        $http = new WordPressSequenceHttpClient([
            ['data' => ['status' => 'active', 'site_url' => 'https://example.test']],
        ]);
        $client = new Client($http, new WordPressMemoryStorage(), 'https://api.webilia.test', 'https://example.test');
        $status = new ConnectionStatus($client);

        $this->assertSame(0, $http->calls());
        $this->assertTrue($status->isConnected());
        $this->assertTrue((new ConnectionStatus($client))->isConnected());
        $this->assertSame(1, $http->calls());
    }

    public function test_transient_status_failure_backs_off_without_revoking(): void
    {
        $storage = new WordPressMemoryStorage();
        $http = new WordPressSequenceHttpClient([
            new TransientException('Timeout'),
            ['data' => ['status' => 'active', 'site_url' => 'https://example.test']],
        ]);
        $client = new Client($http, $storage, Client::DEFAULT_API_URL, 'https://example.test');

        $this->assertTrue((new ConnectionStatus($client))->isConnected());
        $this->assertNotNull($storage->connection());
        $this->assertTrue((new ConnectionStatus($client))->isConnected());
        $this->assertSame(1, $http->calls());
        $this->assertGreaterThanOrEqual(time() + 59, WordPressTestState::$transients['webilia_connect_status_backoff']['expires_at']);
        $this->assertLessThanOrEqual(time() + 120, WordPressTestState::$transients['webilia_connect_status_backoff']['expires_at']);

        ConnectionStatus::clearCache();
        $this->assertTrue((new ConnectionStatus($client))->isConnected());
        $this->assertSame(2, $http->calls());
    }

    public function test_unauthorized_status_removes_the_connection(): void
    {
        $storage = new WordPressMemoryStorage();
        $http = new WordPressSequenceHttpClient([new RequestException('Revoked', 401)]);
        $client = new Client($http, $storage, 'https://api.webilia.test', 'https://example.test');

        $this->assertFalse((new ConnectionStatus($client))->isConnected());
        $this->assertNull($storage->connection());
        $this->assertSame(1, $http->calls());
        $this->assertArrayNotHasKey('webilia_connect_status_backoff', WordPressTestState::$transients);
    }

    public function test_cached_status_does_not_apply_to_a_new_credential(): void
    {
        $storage = new WordPressMemoryStorage();
        $http = new WordPressSequenceHttpClient([
            ['data' => ['status' => 'active', 'site_url' => 'https://example.test']],
            ['data' => ['status' => 'active', 'site_url' => 'https://example.test']],
        ]);
        $client = new Client($http, $storage, 'https://api.webilia.test', 'https://example.test');
        $this->assertTrue((new ConnectionStatus($client))->isConnected());

        $connection = $storage->connection();
        $connection['credential'] = 'wcx_replacement';
        $storage->saveConnection($connection);

        $this->assertTrue((new ConnectionStatus($client))->isConnected());
        $this->assertSame(2, $http->calls());
    }

    public function test_status_and_backoff_are_isolated_by_api_deployment(): void
    {
        $site = 'https://example.test';
        $active = ['data' => ['status' => 'active', 'site_url' => $site]];
        $productionHttp = new WordPressSequenceHttpClient([$active]);
        $customHttp = new WordPressSequenceHttpClient([new TransientException('Timeout'), $active]);
        $rejectedHttp = new WordPressSequenceHttpClient([new RequestException('Revoked', 401)]);
        $production = new Client($productionHttp, new WordPressMemoryStorage(), Client::DEFAULT_API_URL, $site);
        $custom = new Client($customHttp, new WordPressMemoryStorage(), 'https://api.webilia.test/Sandbox', $site);
        $rejected = new Client($rejectedHttp, new WordPressMemoryStorage(), 'https://api.webilia.test/Other', $site);

        $this->assertTrue((new ConnectionStatus($production))->isConnected());
        $this->assertTrue((new ConnectionStatus($custom))->isConnected());
        $this->assertSame(1, $customHttp->calls(), 'The production success cannot satisfy the custom status check.');
        $this->assertFalse((new ConnectionStatus($rejected))->isConnected());
        $this->assertSame(1, $rejectedHttp->calls(), 'A different deployment cannot reuse the custom backoff.');

        $equivalent = new Client($customHttp, new WordPressMemoryStorage(), 'HTTPS://API.WEBILIA.TEST:443/Sandbox/', $site);
        $this->assertSame($custom->apiUrl(), $equivalent->apiUrl());
        $this->assertTrue((new ConnectionStatus($equivalent))->isConnected());
        $this->assertSame(1, $customHttp->calls(), 'Equivalent URLs use the same backoff.');

        ConnectionStatus::clearCache($equivalent);
        $this->assertTrue((new ConnectionStatus($custom))->isConnected());
        $this->assertSame(2, $customHttp->calls());
        $this->assertTrue((new ConnectionStatus($production))->isConnected());
        $this->assertSame(1, $productionHttp->calls(), 'Clearing custom status preserves the production cache.');
    }
}

class UpdateClientTest extends TestCase
{
    public function test_update_response_requires_a_boolean_allowance_and_package(): void
    {
        $connect = new Client(
            new WordPressSequenceHttpClient([
                ['data' => ['allowed' => 'false', 'new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip']],
            ]),
            new WordPressMemoryStorage()
        );
        $client = new UpdateClient($connect, 'vertex-addons-pro', '1.0.0', 'vertex/vertex.php');
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $result = $client->checkUpdate($transient);

        $this->assertObjectNotHasProperty('response', $result);
    }

    public function test_update_response_requires_a_package_url(): void
    {
        $connect = new Client(
            new WordPressSequenceHttpClient([
                ['data' => ['allowed' => true, 'new_version' => '2.0.0', 'download_link' => '']],
            ]),
            new WordPressMemoryStorage()
        );
        $client = new UpdateClient($connect, 'vertex-addons-pro', '1.0.0', 'vertex/vertex.php');
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $result = $client->checkUpdate($transient);

        $this->assertObjectNotHasProperty('response', $result);
    }

    public function test_update_check_uses_one_connect_request_and_memoizes_its_information(): void
    {
        $http = new WordPressSequenceHttpClient([
            ['data' => ['allowed' => true, 'new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip']],
        ]);
        $client = new UpdateClient(
            new Client($http, new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php'
        );
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $client->checkUpdate($transient);
        $client->checkUpdate($transient);
        $client->checkInfo(false, 'plugin_information', (object) ['slug' => 'vertex']);

        $this->assertSame(1, $http->calls());
    }

    public function test_update_check_honors_a_custom_update_capability(): void
    {
        $http = new WordPressSequenceHttpClient([
            ['data' => ['allowed' => true]],
            ['data' => ['allowed' => true, 'new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip']],
        ]);
        $client = new UpdateClient(
            new Client($http, new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            'vertex.pro.custom-update'
        );
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $result = $client->checkUpdate($transient);

        $this->assertSame(2, $http->calls());
        $this->assertSame('vertex.pro.custom-update', $http->payload(0)['capability']);
        $this->assertSame('2.0.0', $result->response['vertex/vertex.php']->new_version);
    }

    public function test_update_check_falls_back_once_when_connect_denies_the_product(): void
    {
        $http = new WordPressSequenceHttpClient([
            ['data' => ['allowed' => false]],
        ]);
        $fallbackCalls = 0;
        $client = new UpdateClient(
            new Client($http, new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            '',
            function () use (&$fallbackCalls) {
                ++$fallbackCalls;

                return (object) ['new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip'];
            }
        );
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $client->checkUpdate($transient);
        $client->checkUpdate($transient);

        $this->assertSame(1, $http->calls());
        $this->assertSame(1, $fallbackCalls);
    }

    public function test_transient_update_failure_does_not_call_legacy_fallback(): void
    {
        $http = new WordPressSequenceHttpClient([new TransientException('Rate limited')]);
        $fallbackCalls = 0;
        $client = new UpdateClient(
            new Client($http, new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            '',
            function () use (&$fallbackCalls) {
                ++$fallbackCalls;

                return (object) ['new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip'];
            }
        );
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $result = $client->checkUpdate($transient);
        $client->checkUpdate($transient);

        $this->assertSame(1, $http->calls());
        $this->assertSame(0, $fallbackCalls);
        $this->assertObjectNotHasProperty('response', $result);
    }

    public function test_unavailable_connect_product_uses_legacy_fallback(): void
    {
        $http = new WordPressSequenceHttpClient([new RequestException('Product unavailable', 404)]);
        $fallbackCalls = 0;
        $client = new UpdateClient(
            new Client($http, new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            '',
            function () use (&$fallbackCalls) {
                ++$fallbackCalls;

                return (object) ['new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip'];
            }
        );
        $transient = (object) ['checked' => ['vertex/vertex.php' => '1.0.0']];

        $result = $client->checkUpdate($transient);

        $this->assertSame(1, $http->calls());
        $this->assertSame(1, $fallbackCalls);
        $this->assertSame('2.0.0', $result->response['vertex/vertex.php']->new_version);
    }

    public function test_waf_forbidden_update_does_not_call_legacy_fallback(): void
    {
        WordPressTestState::$httpResponse = ['status' => 403, 'body' => 'Forbidden'];
        $fallbackCalls = 0;
        $client = new UpdateClient(
            new Client(new WordPressHttpClient(), new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            '',
            function () use (&$fallbackCalls) {
                ++$fallbackCalls;

                return false;
            }
        );

        try {
            $result = $client->checkUpdate((object) ['checked' => ['vertex/vertex.php' => '1.0.0']]);

            $this->assertSame(0, $fallbackCalls);
            $this->assertObjectNotHasProperty('response', $result);
        } finally {
            WordPressTestState::$httpResponse = ['status' => 200, 'body' => '{}'];
        }
    }

    public function test_json_application_forbidden_update_still_uses_legacy_fallback(): void
    {
        WordPressTestState::$httpResponse = ['status' => 403, 'body' => '{"message":"Product forbidden"}'];
        $fallbackCalls = 0;
        $client = new UpdateClient(
            new Client(new WordPressHttpClient(), new WordPressMemoryStorage()),
            'vertex-addons-pro',
            '1.0.0',
            'vertex/vertex.php',
            '',
            '',
            function () use (&$fallbackCalls) {
                ++$fallbackCalls;

                return (object) ['new_version' => '2.0.0', 'download_link' => 'https://example.test/update.zip'];
            }
        );

        try {
            $result = $client->checkUpdate((object) ['checked' => ['vertex/vertex.php' => '1.0.0']]);

            $this->assertSame(1, $fallbackCalls);
            $this->assertSame('2.0.0', $result->response['vertex/vertex.php']->new_version);
        } finally {
            WordPressTestState::$httpResponse = ['status' => 200, 'body' => '{}'];
        }
    }
}

class WordPressSequenceHttpClient implements HttpClient
{
    /** @var array<int, array<string, mixed>|\Throwable> */
    private $responses;
    private $calls = 0;
    /** @var array<int, array<string, mixed>> */
    private $payloads = [];

    /** @param array<int, array<string, mixed>|\Throwable> $responses */
    public function __construct(array $responses)
    {
        $this->responses = $responses;
    }

    public function post(string $url, array $payload, array $headers = []): array
    {
        ++$this->calls;
        $this->payloads[] = $payload;

        $response = array_shift($this->responses);
        if ($response instanceof \Throwable) {
            throw $response;
        }

        return $response ?? [];
    }

    public function calls(): int
    {
        return $this->calls;
    }

    /** @return array<string, mixed> */
    public function payload(int $index): array
    {
        return $this->payloads[$index] ?? [];
    }
}

class WordPressMemoryStorage implements \Webilia\Connect\Contracts\Storage, \Webilia\Connect\Contracts\ConditionalConnectionStorage
{
    /** @var array<string, mixed>|null */
    private $connection = [
        'connection_id' => 1,
        'credential' => 'wcx_test',
        'site_url' => 'https://example.test',
        'status' => 'active',
    ];

    public function connection(): ?array { return $this->connection; }
    public function saveConnection(array $connection): void { $this->connection = $connection; }
    public function saveConnectionIfCurrent(array $connection, ?string $expectedCredential, ?string $expectedRevision): bool
    {
        if (($this->connection['credential'] ?? null) !== $expectedCredential || ($this->connection['connection_revision'] ?? null) !== $expectedRevision) { return false; }
        $this->connection = $connection;

        return true;
    }
    public function forgetConnection(): void { $this->connection = null; }
    public function forgetConnectionIfCurrent(string $expectedCredential, ?string $expectedRevision): bool
    {
        if (($this->connection['credential'] ?? null) !== $expectedCredential || ($this->connection['connection_revision'] ?? null) !== $expectedRevision) { return false; }
        $this->connection = null;

        return true;
    }
    public function forgetConnectionWithCredential(string $expectedCredential): bool
    {
        if (($this->connection['credential'] ?? null) !== $expectedCredential) { return false; }
        $this->connection = null;

        return true;
    }
    public function pending(string $state): ?array { return null; }
    public function savePending(array $pending): void {}
    public function forgetPending(string $state): void {}
    public function authorization(string $key): ?array { return null; }
    public function saveAuthorization(string $key, array $authorization): void {}
    public function forgetAuthorization(string $key): void {}
}

class WordPressTestState
{
    /** @var array<string, mixed> */
    public static $options = [];
    /** @var array<string, array{value:mixed, expires_at:int}> */
    public static $transients = [];
    public static $salt = 'initial';
    /** @var array{status:int, body:string}|TestHttpError */
    public static $httpResponse = ['status' => 200, 'body' => '{}'];
    public static $httpArgs = [];
}

class TestHttpError
{
    private string $message;

    public function __construct(string $message) { $this->message = $message; }
    public function get_error_message(): string { return $this->message; }
}

function add_filter($hook, $callback, $priority = 10, $acceptedArgs = 1): void {}

function get_option($option, $default = false)
{
    return WordPressTestState::$options[$option] ?? $default;
}

function update_option($option, $value, $autoload = null): bool
{
    if (array_key_exists($option, WordPressTestState::$options) && WordPressTestState::$options[$option] === $value) {
        return false;
    }

    WordPressTestState::$options[$option] = $value;

    return true;
}

function delete_option($option): bool
{
    if (! array_key_exists($option, WordPressTestState::$options)) {
        return false;
    }

    unset(WordPressTestState::$options[$option]);

    return true;
}

function add_option($option, $value = '', $deprecated = '', $autoload = 'yes'): bool
{
    if (array_key_exists($option, WordPressTestState::$options)) {
        return false;
    }

    WordPressTestState::$options[$option] = $value;

    return true;
}

function get_transient($transient)
{
    $value = WordPressTestState::$transients[$transient] ?? null;
    if ($value === null || ($value['expires_at'] !== 0 && $value['expires_at'] <= time())) {
        unset(WordPressTestState::$transients[$transient]);

        return false;
    }

    return $value['value'];
}

function set_transient($transient, $value, $expiration = 0): bool
{
    WordPressTestState::$transients[$transient] = [
        'value' => $value,
        'expires_at' => $expiration > 0 ? time() + $expiration : 0,
    ];

    return true;
}

function delete_transient($transient): bool
{
    if (! array_key_exists($transient, WordPressTestState::$transients)) {
        return false;
    }

    unset(WordPressTestState::$transients[$transient]);

    return true;
}

function wp_json_encode($value): string
{
    return json_encode($value);
}

function wp_rand($min, $max): int
{
    return $min;
}

function wp_salt($scheme = 'auth'): string
{
    return WordPressTestState::$salt;
}

function wp_remote_post($url, array $args)
{
    WordPressTestState::$httpArgs = $args;
    return WordPressTestState::$httpResponse;
}

function wp_remote_get($url, array $args)
{
    WordPressTestState::$httpArgs = $args;
    return WordPressTestState::$httpResponse;
}

function is_wp_error($thing): bool
{
    return $thing instanceof TestHttpError;
}

function wp_remote_retrieve_response_code(array $response): int
{
    return $response['status'];
}

function wp_remote_retrieve_body(array $response): string
{
    return $response['body'];
}

if (! defined('WEBILIA_CONNECT_KEY')) {
    define('WEBILIA_CONNECT_KEY', 'webilia-connect-test-key');
}
