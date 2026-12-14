// A page that loads the hosted bundle and uses only privasys-auth-client.d.ts,
// as an adopter does. Compiled by scripts/check-client-dts.mjs; never run.
import type { AppChannel, ChannelEnd, Session } from '../../dist/privasys-auth-client';

async function start(): Promise<void> {
    const frame = new window.Privasys.AuthFrame({ clientId: 'c1', appName: 'App', apps: ['app.example.test'] });
    const session: Session = await frame.connect();
    const channel: AppChannel = await Privasys.AuthFrame.prototype.app.call(frame, 'app.example.test');
    const r: Response = await channel.fetch('/api/me', { method: 'POST', body: '{}' });
    const ws = channel.webSocket('/events', { messages: 'text' });
    ws.onmessage = (e: MessageEvent) => console.log(e.data, r.status, session.method);
    channel.onState((state, ended: ChannelEnd | null) => {
        if (state === 'signed-out' && ended?.needs === 'approval') void frame.reconnectPrompt('app.example.test', { texts: { title: 'x' } });
    });
    try {
        await frame.app('app.example.test', { silent: true });
    } catch (e) {
        if (e instanceof window.Privasys.ApprovalRequiredError) console.log(e.reason);
        if (e instanceof Privasys.SdkVersionError) console.log(e.side);
    }
}
void start;
