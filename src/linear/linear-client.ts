import { assertSafeOutboundUrlSync, safeFetch, type OutboundUrlPolicy } from '../core/ssrf.js';
import type { LinearStateType } from '../types/domain.js';

export interface CreateLinearIssueInput {
  apiKey: string;
  teamId: string;
  title: string;
  description: string;
  priority?: 0 | 1 | 2 | 3 | 4;
  labelNames?: string[];
}

export interface LinearIssueResult {
  id: string;
  identifier: string;
  url: string;
  title: string;
  stateName: string;
  stateType: LinearStateType;
}

export interface CreateLinearCommentInput {
  apiKey: string;
  issueId: string;
  body: string;
}

export interface LinearCommentResult {
  id: string;
  body: string;
}

export interface LinearClientOptions {
  /** Defaults strictly to `https://api.linear.app/graphql`. */
  endpoint?: string;
  /** Must only be set to true in automated test suites using local HTTP mock servers. */
  allowInsecureLocalTest?: boolean;
  fetchFn?: typeof fetch;
}

export interface LinearApiClient {
  createIssue(input: CreateLinearIssueInput): Promise<LinearIssueResult>;
  createComment(input: CreateLinearCommentInput): Promise<LinearCommentResult>;
}

const ISSUE_CREATE_MUTATION = `
mutation AskBridgeIssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      url
      title
      state {
        name
        type
      }
    }
  }
}
`.trim();

const COMMENT_CREATE_MUTATION = `
mutation AskBridgeCommentCreate($input: CommentCreateInput!) {
  commentCreate(input: $input) {
    success
    comment {
      id
      body
    }
  }
}
`.trim();

interface LinearGraphqlResponse<T> {
  data?: T;
  errors?: Array<{ message?: string }>;
}

function normalizeStateType(raw: string | undefined): LinearStateType {
  switch ((raw ?? '').toLowerCase()) {
    case 'triage':
      return 'triage';
    case 'backlog':
      return 'backlog';
    case 'unstarted':
      return 'unstarted';
    case 'started':
      return 'started';
    case 'completed':
      return 'completed';
    case 'canceled':
    case 'cancelled':
      return 'canceled';
    default:
      return 'triage';
  }
}

export class HttpLinearClient implements LinearApiClient {
  private readonly endpoint: string;
  private readonly policy: OutboundUrlPolicy;
  private readonly fetchFn: typeof fetch;

  constructor(options: LinearClientOptions = {}) {
    const endpoint = options.endpoint ?? 'https://api.linear.app/graphql';
    this.policy = {
      allowedHosts: ['api.linear.app'],
      allowInsecureLocalTest: options.allowInsecureLocalTest ?? false,
      resolveDns: !options.allowInsecureLocalTest && !options.fetchFn,
    };
    // Fail closed at construction if endpoint violates SSRF policy
    assertSafeOutboundUrlSync(endpoint, this.policy);
    this.endpoint = endpoint;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async createIssue(input: CreateLinearIssueInput): Promise<LinearIssueResult> {
    const variables = {
      input: {
        teamId: input.teamId,
        title: input.title,
        description: input.description,
        priority: input.priority ?? 0,
        ...(input.labelNames && input.labelNames.length > 0 ? { labelNames: input.labelNames } : {}),
      },
    };

    const data = await this.graphql<{
      issueCreate?: {
        success?: boolean;
        issue?: {
          id: string;
          identifier: string;
          url: string;
          title: string;
          state?: { name?: string; type?: string };
        };
      };
    }>(input.apiKey, ISSUE_CREATE_MUTATION, variables);

    const created = data.issueCreate;
    if (!created?.success || !created.issue) {
      throw new Error('Linear issueCreate returned unsuccessful response');
    }

    return {
      id: created.issue.id,
      identifier: created.issue.identifier,
      url: created.issue.url,
      title: created.issue.title,
      stateName: created.issue.state?.name ?? 'Triage',
      stateType: normalizeStateType(created.issue.state?.type),
    };
  }

  async createComment(input: CreateLinearCommentInput): Promise<LinearCommentResult> {
    const variables = {
      input: {
        issueId: input.issueId,
        body: input.body,
      },
    };

    const data = await this.graphql<{
      commentCreate?: {
        success?: boolean;
        comment?: {
          id: string;
          body: string;
        };
      };
    }>(input.apiKey, COMMENT_CREATE_MUTATION, variables);

    const created = data.commentCreate;
    if (!created?.success || !created.comment) {
      throw new Error('Linear commentCreate returned unsuccessful response');
    }

    return {
      id: created.comment.id,
      body: created.comment.body,
    };
  }

  private async graphql<T>(
    apiKey: string,
    query: string,
    variables: Record<string, unknown>,
  ): Promise<T> {
    const res = await safeFetch(
      this.endpoint,
      {
        method: 'POST',
        headers: {
          Authorization: apiKey,
          'Content-Type': 'application/json; charset=utf-8',
          Accept: 'application/json',
        },
        body: JSON.stringify({ query, variables }),
      },
      this.policy,
      this.fetchFn,
    );

    if (!res.ok) {
      throw new Error(`Linear GraphQL HTTP ${res.status}`);
    }

    const json = (await res.json()) as LinearGraphqlResponse<T>;
    if (Array.isArray(json.errors) && json.errors.length > 0) {
      const msg = json.errors.map((e) => e.message ?? 'unknown').join('; ');
      throw new Error(`Linear GraphQL error: ${msg}`);
    }

    if (!json.data) {
      throw new Error('Linear GraphQL returned empty data');
    }

    return json.data;
  }
}
