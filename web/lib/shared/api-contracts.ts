export type ApiSuccess<T> = {
  ok: true;
  data: T;
  requestId: string;
};

export type ApiFailure = {
  ok: false;
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
  requestId: string;
};

export type ApiResponse<T> = ApiSuccess<T> | ApiFailure;

export type EngineConnectionState =
  | 'not_configured'
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'degraded';

export interface EngineStatusDto {
  state: EngineConnectionState;
  protocol: 'msgpack' | 'json' | null;
  endpointLabel: string | null;
  checkedAt: string | null;
  message: string;
}

export interface EngineVersionDto {
  version: string;
  rubyVersion?: string;
  apiVersion?: string;
}

export type OperationLifecycle =
  | 'draft'
  | 'awaiting_approval'
  | 'approved'
  | 'queued'
  | 'dispatching'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancel_requested'
  | 'cancelled';

export interface OperationSummaryDto {
  id: string;
  workspaceId: string;
  requestedBy: string;
  action: string;
  status: OperationLifecycle;
  createdAt: string;
  updatedAt: string;
}

export interface WorkspaceDto {
  id: string;
  slug: string;
  displayName: string;
  description: string;
  status: 'active' | 'standby' | 'archived';
  createdAt: string;
  updatedAt: string;
}
