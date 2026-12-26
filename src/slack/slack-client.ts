import { assertSafeOutboundUrlSync, safeFetch, type OutboundUrlPolicy } from '../core/ssrf.js';

export interface SlackPostMessageInput {
  botToken: string;
  channel: string;
  text: string;
  threadTs?: string;
}

export interface SlackPostMessageResult {
  ok: boolean;
  channel: string;
  ts: string;
}

export interface SlackMessageSnapshot {
  ts: string;
  threadTs: string;
  text: string;
  userId: string;
  userName: string;
  teamId?: string;
}

export interface SlackClientOptions {
  /** Defaults strictly to `https://slack.com/api`. */
  apiBaseUrl?: string;
  /** Must only be set to true in automated test suites using local HTTP mock servers. */
  allowInsecureLocalTest?: boolean;
  fetchFn?: typeof fetch;
}

export interface SlackApiClient {
  postMessage(input: SlackPostMessageInput): Promise<SlackPostMessageResult>;
  getThreadMessage(params: {
    botToken: string;
    channel: string;
    messageTs: string;
  }): Promise<SlackMessageSnapshot | null>;
  getUserDisplayName(params: { botToken: string; userId: string }): Promise<string>;
}

interface SlackApiResponse {
  ok?: boolean;
  error?: string;
  channel?: string;
  ts?: string;
  messages?: Array<{
    ts?: string;
    thread_ts?: string;
    text?: string;
    user?: string;
    team?: string;
  }>;
  user?: {
    id?: string;
    real_name?: string;
    name?: string;
    profile?: {
      display_name?: string;
      real_name?: string;
    };
  };
}

export class HttpSlackClient implements SlackApiClient {
  private readonly apiBaseUrl: string;
  private readonly policy: OutboundUrlPolicy;
  private readonly fetchFn: typeof fetch;

  constructor(options: SlackClientOptions = {}) {
    const base = (options.apiBaseUrl ?? 'https://slack.com/api').replace(/\/+$/, '');
    this.policy = {
      allowedHosts: ['slack.com'],
      allowInsecureLocalTest: options.allowInsecureLocalTest ?? false,
      resolveDns: !options.allowInsecureLocalTest && !options.fetchFn,
    };
    // Validate base URL immediately at construction time to fail closed on SSRF misconfiguration
    assertSafeOutboundUrlSync(`${base}/chat.postMessage`, this.policy);
    this.apiBaseUrl = base;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async postMessage(input: SlackPostMessageInput): Promise<SlackPostMessageResult> {
    const url = `${this.apiBaseUrl}/chat.postMessage`;
    const body: Record<string, unknown> = {
      channel: input.channel,
      text: input.text,
      unfurl_links: false,
      unfurl_media: false,
    };
    if (input.threadTs) {
      body['thread_ts'] = input.threadTs;
    }

    const data = await this.callJsonApi(url, input.botToken, body);
    if (!data.ok || !data.ts) {
      throw new Error(`Slack chat.postMessage failed: ${data.error ?? 'unknown_error'}`);
    }

    return {
      ok: true,
      channel: data.channel ?? input.channel,
      ts: data.ts,
    };
  }

  async getThreadMessage(params: {
    botToken: string;
    channel: string;
    messageTs: string;
  }): Promise<SlackMessageSnapshot | null> {
    const query = new URLSearchParams({
      channel: params.channel,
      ts: params.messageTs,
      limit: '1',
      inclusive: 'true',
    });
    const url = `${this.apiBaseUrl}/conversations.replies?${query.toString()}`;
    const res = await safeFetch(
      url,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${params.botToken}`,
          Accept: 'application/json',
        },
      },
      this.policy,
      this.fetchFn,
    );

    if (!res.ok) {
      throw new Error(`Slack conversations.replies HTTP ${res.status}`);
    }

    const data = (await res.json()) as SlackApiResponse;
    if (!data.ok || !Array.isArray(data.messages) || data.messages.length === 0) {
      return null;
    }

    const msg = data.messages[0]!;
    const userId = msg.user ?? 'unknown';
    const userName = userId !== 'unknown'
      ? await this.getUserDisplayName({ botToken: params.botToken, userId }).catch(() => userId)
      : 'Slack User';

    return {
      ts: msg.ts ?? params.messageTs,
      threadTs: msg.thread_ts ?? msg.ts ?? params.messageTs,
      text: msg.text ?? '',
      userId,
      userName,
      teamId: msg.team,
    };
  }

  async getUserDisplayName(params: { botToken: string; userId: string }): Promise<string> {
    const query = new URLSearchParams({ user: params.userId });
    const url = `${this.apiBaseUrl}/users.info?${query.toString()}`;
    const res = await safeFetch(
      url,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${params.botToken}`,
          Accept: 'application/json',
        },
      },
      this.policy,
      this.fetchFn,
    );

    if (!res.ok) {
      return params.userId;
    }

    const data = (await res.json()) as SlackApiResponse;
    if (!data.ok || !data.user) {
      return params.userId;
    }

    return (
      data.user.profile?.display_name?.trim() ||
      data.user.profile?.real_name?.trim() ||
      data.user.real_name?.trim() ||
      data.user.name?.trim() ||
      params.userId
    );
  }

  private async callJsonApi(
    url: string,
    botToken: string,
    payload: Record<string, unknown>,
  ): Promise<SlackApiResponse> {
    const res = await safeFetch(
      url,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${botToken}`,
          'Content-Type': 'application/json; charset=utf-8',
          Accept: 'application/json',
        },
        body: JSON.stringify(payload),
      },
      this.policy,
      this.fetchFn,
    );

    if (!res.ok) {
      throw new Error(`Slack API HTTP ${res.status}`);
    }

    return (await res.json()) as SlackApiResponse;
  }
}
