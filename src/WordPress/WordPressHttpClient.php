<?php

namespace Webilia\Connect\WordPress;

use Webilia\Connect\Contracts\GetHttpClient;
use Webilia\Connect\Contracts\TimeoutHttpClient;
use Webilia\Connect\Exception\RequestException;
use Webilia\Connect\Exception\TransientException;

final class WordPressHttpClient implements GetHttpClient, TimeoutHttpClient
{
    private array $redirectOptions;

    public function __construct(bool $followRedirects = true)
    {
        $this->redirectOptions = $followRedirects ? [] : ['redirection' => 0];
    }

    /** @inheritDoc */
    public function post(string $url, array $payload, array $headers = []): array
    {
        return $this->postWithTimeout($url, $payload, $headers, 15);
    }

    /** @param array<string, mixed> $payload @param array<string, string> $headers */
    public function postWithTimeout(string $url, array $payload, array $headers, int $timeout): array
    {
        $response = wp_remote_post($url, [
            'timeout' => $timeout,
            'headers' => array_merge(['Accept' => 'application/json', 'Content-Type' => 'application/json'], $headers),
            'body' => wp_json_encode($payload),
        ] + $this->redirectOptions);

        return $this->decode($response);
    }

    /** @inheritDoc */
    public function get(string $url, array $query = [], array $headers = []): array
    {
        if ($query !== []) {
            $url .= (strpos($url, '?') === false ? '?' : '&').http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }

        return $this->decode(wp_remote_get($url, [
            'timeout' => 15,
            'headers' => array_merge(['Accept' => 'application/json'], $headers),
        ] + $this->redirectOptions));
    }

    /** @param array<string, mixed>|\WP_Error $response */
    private function decode($response): array
    {
        if (is_wp_error($response)) {
            throw new TransientException($response->get_error_message());
        }

        $status = (int) wp_remote_retrieve_response_code($response);
        $rawBody = (string) wp_remote_retrieve_body($response);
        if ($status >= 200 && $status < 300 && trim($rawBody) === '') {
            return [];
        }

        $body = json_decode($rawBody, true);
        if (! is_array($body)) {
            // Connect API errors are JSON. A non-JSON 403 comes from an upstream
            // block such as AWS WAF, so retry it instead of treating it as denial.
            if ($status === 403 || $this->isTransientStatus($status)) {
                throw new TransientException('Webilia Connect returned an invalid response.', $status);
            }

            throw new RequestException('Webilia Connect returned an invalid response.', $status);
        }

        if ($status < 200 || $status >= 300) {
            $message = (string) ($body['message'] ?? 'Webilia Connect request failed.');
            if ($this->isTransientStatus($status)) {
                throw new TransientException($message, $status);
            }

            throw new RequestException($message, $status);
        }

        return $body;
    }

    private function isTransientStatus(int $status): bool
    {
        return $status === 408 || $status === 425 || $status === 429 || $status >= 500;
    }
}
