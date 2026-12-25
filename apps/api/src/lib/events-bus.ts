import { EventEmitter } from 'node:events';

export interface RealtimeStreamEvent {
  type:
    | 'gateway_decision'
    | 'telemetry_event'
    | 'detection_finding'
    | 'incident_updated'
    | 'remediation_updated'
    | 'score_updated'
    | 'notification_delivery'
    | 'scan_completed'
    | 'automation_sweep';
  orgId: string;
  projectId?: string;
  timestamp: string;
  data: unknown;
}

class SecurityEventBus {
  private readonly emitter = new EventEmitter();

  constructor() {
    this.emitter.setMaxListeners(200);
  }

  publish(event: RealtimeStreamEvent): void {
    this.emitter.emit(`org:${event.orgId}`, event);
    this.emitter.emit('platform:all', event);
  }

  subscribeOrg(orgId: string, handler: (event: RealtimeStreamEvent) => void): () => void {
    const channel = `org:${orgId}`;
    this.emitter.on(channel, handler);
    return () => {
      this.emitter.off(channel, handler);
    };
  }

  subscribePlatform(handler: (event: RealtimeStreamEvent) => void): () => void {
    this.emitter.on('platform:all', handler);
    return () => {
      this.emitter.off('platform:all', handler);
    };
  }
}

export const securityEventBus = new SecurityEventBus();
