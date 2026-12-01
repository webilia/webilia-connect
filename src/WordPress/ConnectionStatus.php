<?php

namespace Webilia\Connect\WordPress;

use Webilia\Connect\Client;
use Webilia\Connect\Exception\RequestException;
use Webilia\Connect\Exception\TransientException;

/**
 * Cache on-demand connection checks across WordPress requests.
 */
final class ConnectionStatus
{
    private const SUCCESS_TRANSIENT = 'webilia_connect_status';
    private const BACKOFF_TRANSIENT = 'webilia_connect_status_backoff';
    private const SUCCESS_SECONDS = 300;

    private Client $client;
    private string $error = '';

    public function __construct(Client $client)
    {
        $this->client = $client;
    }

    public function isConnected(): bool
    {
        if (! $this->client->isConnected()) {
            self::clearCache($this->client);

            return false;
        }

        $connection = $this->client->connection();
        if (! $connection) {
            return false;
        }

        $credentialHash = hash('sha256', $connection->credential());
        [$success, $backoff] = self::cacheKeys($this->client);
        if ($this->cached($success, $credentialHash) || $this->cached($backoff, $credentialHash)) {
            return true;
        }

        try {
            $connected = $this->client->verifyConnection();
            self::clearCache($this->client);
            if ($connected) {
                set_transient($success, $credentialHash, self::SUCCESS_SECONDS);
            }

            return $connected;
        } catch (TransientException $exception) {
            $this->error = $exception->getMessage();
            // Keep the local connection during an outage and spread retries out.
            set_transient($backoff, $credentialHash, wp_rand(60, 120));

            return true;
        } catch (RequestException $exception) {
            $this->error = $exception->getMessage();
            if ($exception->getCode() === 401) {
                self::clearCache($this->client);
            }

            return false;
        }
    }

    public function error(): string
    {
        return $this->error;
    }

    public static function clearCache(?Client $client = null): void
    {
        [$success, $backoff] = self::cacheKeys($client);
        delete_transient($success);
        delete_transient($backoff);
    }

    /** @return array{string, string} */
    private static function cacheKeys(?Client $client): array
    {
        $apiUrl = $client ? $client->apiUrl() : Client::DEFAULT_API_URL;
        $suffix = $apiUrl === Client::DEFAULT_API_URL ? '' : '_'.hash('sha256', $apiUrl);

        return [self::SUCCESS_TRANSIENT.$suffix, self::BACKOFF_TRANSIENT.$suffix];
    }

    private function cached(string $name, string $credentialHash): bool
    {
        return get_transient($name) === $credentialHash;
    }
}
