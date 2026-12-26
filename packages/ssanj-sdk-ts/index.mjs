/**
 * Zero-dependency ESM client for the SSANJ Code headless daemon (v3.5.0).
 */

export class SsanjApiError extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {string} message
   * @param {unknown} [body]
   */
  constructor(status, code, message, body = null) {
    super(message);
    this.name = 'SsanjApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

export class SsanjClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl]
   * @param {Record<string, string>} [options.headers]
   * @param {typeof globalThis.fetch} [options.fetchImpl]
   */
  constructor({ baseUrl = 'http://127.0.0.1:4319', headers = {}, fetchImpl = globalThis.fetch } = {}) {
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('A fetch implementation is required.');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.headers = { ...headers };
    this.fetchImpl = fetchImpl;
  }

  async #request(method, routePath, { body, query, signal } = {}) {
    const url = new URL(`${this.baseUrl}${routePath}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== null) {
          url.searchParams.set(key, String(value));
        }
      }
    }

    const headers = {
      Accept: 'application/json',
      ...this.headers,
    };
    const init = { method, headers, signal };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }

    const response = await this.fetchImpl(url.toString(), init);
    const text = await response.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { raw: text };
      }
    }

    if (!response.ok) {
      const code = parsed && typeof parsed.error === 'string' ? parsed.error : `http_${response.status}`;
      const message =
        parsed && typeof parsed.message === 'string'
          ? parsed.message
          : `Request failed with HTTP ${response.status}`;
      throw new SsanjApiError(response.status, code, message, parsed);
    }

    return parsed;
  }

  /** GET /v1/health */
  health({ signal } = {}) {
    return this.#request('GET', '/v1/health', { signal });
  }

  /** POST /v1/sessions */
  createSession(input = {}, { signal } = {}) {
    return this.#request('POST', '/v1/sessions', { body: input, signal });
  }

  /** GET /v1/sessions/:id */
  getSession(sessionId, { signal } = {}) {
    return this.#request('GET', `/v1/sessions/${encodeURIComponent(sessionId)}`, { signal });
  }

  /** POST /v1/swarm */
  dispatchSwarm(input, { signal } = {}) {
    return this.#request('POST', '/v1/swarm', { body: input, signal });
  }

  /** GET /v1/sessions/:id/events?format=json */
  getSessionEvents(sessionId, { since, signal } = {}) {
    return this.#request('GET', `/v1/sessions/${encodeURIComponent(sessionId)}/events`, {
      query: { format: 'json', since },
      signal,
    });
  }

  /**
   * Streams Server-Sent Events from GET /v1/sessions/:id/events.
   * Resolves when the stream closes or is aborted via `signal`.
   */
  async streamSessionEvents(sessionId, { onEvent, since, signal } = {}) {
    if (typeof onEvent !== 'function') {
      throw new TypeError('onEvent callback function is required.');
    }
    const url = new URL(`${this.baseUrl}/v1/sessions/${encodeURIComponent(sessionId)}/events`);
    if (since !== undefined && since !== null) {
      url.searchParams.set('since', String(since));
    }

    const response = await this.fetchImpl(url.toString(), {
      method: 'GET',
      headers: {
        Accept: 'text/event-stream',
        ...this.headers,
      },
      signal,
    });

    if (!response.ok) {
      const text = await response.text();
      let parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { raw: text };
      }
      throw new SsanjApiError(
        response.status,
        parsed?.error ?? `http_${response.status}`,
        parsed?.message ?? `SSE request failed with HTTP ${response.status}`,
        parsed
      );
    }

    if (!response.body) {
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let boundary;
      while ((boundary = buffer.indexOf('\n\n')) !== -1) {
        const block = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        const dataLines = [];
        for (const line of block.split(/\r?\n/)) {
          if (line.startsWith('data:')) {
            dataLines.push(line.slice(5).trimStart());
          }
        }
        if (dataLines.length > 0) {
          const rawData = dataLines.join('\n');
          onEvent(JSON.parse(rawData));
        }
      }
    }
  }

  /** POST /v1/hunks/:id/approve */
  approveHunk(hunkId, input, { signal } = {}) {
    return this.#request('POST', `/v1/hunks/${encodeURIComponent(hunkId)}/approve`, {
      body: input,
      signal,
    });
  }

  /** POST /v1/ci/verify */
  ciVerify(input = {}, { signal } = {}) {
    return this.#request('POST', '/v1/ci/verify', { body: input, signal });
  }
}

/**
 * Convenience factory returning a configured SsanjClient instance.
 */
export function createClient(options = {}) {
  return new SsanjClient(options);
}
