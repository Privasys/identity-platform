// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * The SDK's own screens, drawn on the page in the sign-in gate's layout: the
 * gate's stylesheet and classes, its header with the "Secured by Privasys ID"
 * seal, the explanation on the left and the action on the right on laptops,
 * one column on phones, and its footer. A page that set `screens: 'app'` (or
 * a headless gate) draws its own instead.
 *
 * Every text is set as text; markup is only the gate's constant icons and the
 * illustrations (see test/trusted-html.test.ts).
 */

import { el } from '../ui/dom';
import { ICON_LOGO } from '../ui/icons';
import {
    ICON_ILLUS_FILES_LOCKED, ICON_ILLUS_NEW_VERSION, ICON_ILLUS_NOT_APPROVED, ICON_ILLUS_PHONE, ICON_ILLUS_PLATFORM,
    ICON_ILLUS_SECURE_CHANNEL, ICON_ILLUS_SESSION, ICON_ILLUS_SHARE_MORE, ICON_ILLUS_UPDATE, ICON_ILLUS_WAIT,
} from '../ui/illustrations';
import { MODAL_CSS } from '../ui/styles';
import { themeClasses, themeProperties, themeStylesheet, type AuthTheme } from '../theme';
import { word, type ScreenCopy, type Texts } from './screen-copy';

const ILLUSTRATIONS: Record<string, string> = {
    'new-version': ICON_ILLUS_NEW_VERSION,
    platform: ICON_ILLUS_PLATFORM,
    phone: ICON_ILLUS_PHONE,
    'secure-channel': ICON_ILLUS_SECURE_CHANNEL,
    'files-locked': ICON_ILLUS_FILES_LOCKED,
    'not-approved': ICON_ILLUS_NOT_APPROVED,
    wait: ICON_ILLUS_WAIT,
    session: ICON_ILLUS_SESSION,
    update: ICON_ILLUS_UPDATE,
    'share-more': ICON_ILLUS_SHARE_MORE,
};

/** What the screens add to the gate's stylesheet. */
const SCREEN_CSS = /* css */ `
:host(.in-page) { position: relative; inset: auto; z-index: auto; overflow: visible; animation: none; opacity: 1; }
:host(.in-page) .page { min-height: 0; grid-template-columns: 1fr; }
:host(.in-page) .brand-panel { display: none; }
:host(.in-page) .auth-panel { margin: 0 auto; padding: 32px 24px; max-width: 420px; width: 100%; }
.screen-illus { display: flex; justify-content: center; margin-bottom: 18px; }
.screen-illus svg { width: 170px; height: 136px; display: block; }
.screen-heading { font-size: 20px; font-weight: 600; letter-spacing: -0.01em; color: #0F172A; margin-bottom: 8px; }
.screen-text { font-size: 13px; line-height: 1.55; color: #64748B; margin-bottom: 20px; max-width: 340px; }
.screen-facts { width: 100%; border: 1px solid #E2E8F0; border-radius: 12px; padding: 4px 14px; margin-bottom: 18px; text-align: left; }
.screen-fact { display: flex; justify-content: space-between; gap: 12px; padding: 9px 0; font-size: 13px; }
.screen-fact + .screen-fact { border-top: 1px solid #F1F5F9; }
.screen-fact-label { color: #64748B; }
.screen-fact-value { color: #0F172A; font-weight: 500; text-align: right; font-variant-numeric: tabular-nums; }
.screen-steps { margin: 0 auto 20px; }
.screen-actions { width: 100%; display: flex; flex-direction: column; }
.screen-links { display: flex; justify-content: center; flex-wrap: wrap; gap: 4px 12px; margin-top: 14px; }
.screen-status { font-size: 13px; color: #64748B; min-height: 18px; margin-top: 12px; }
@media (max-width: 768px) {
    .screen-illus svg { width: 140px; height: 112px; }
    /* The gate hides the explanation on phones; the right panel stands alone. */
    .brand-panel { display: none; }
    .auth-panel { padding-top: 24px; }
}
@media (prefers-color-scheme: dark) {
    .screen-heading { color: #F1F5F9; }
    .screen-text, .screen-fact-label, .screen-status { color: #94A3B8; }
    .screen-fact-value { color: #E2E8F0; }
    .screen-facts { border-color: rgba(255,255,255,0.12); }
    .screen-fact + .screen-fact { border-color: rgba(255,255,255,0.08); }
}
`;

export interface ScreenAction {
    label: string;
    hint?: string;
    /** Carries the Privasys mark (an action that asks the wallet). */
    wallet?: boolean;
    run: () => void;
}

export interface ScreenLink {
    label: string;
    run: () => void;
}

export interface ScreenView extends ScreenCopy {
    steps?: [string, 'done' | 'now' | 'todo'][];
    facts?: [string, string][];
    actions?: ScreenAction[];
    links?: ScreenLink[];
    status?: string;
}

export interface ScreensOptions {
    appName: string;
    app?: { logoUrl?: string; displayName?: string };
    theme?: AuthTheme;
    legal?: boolean;
    texts?: Texts;
    /** Where to draw: an element of the page (one column, no header), or
     *  null for the whole window, as the gate's page presentation. */
    container: () => HTMLElement | null;
}

/** One screen at a time, on the page; replaced by the next, removed by hide(). */
export class Screens {
    private host: HTMLElement | null = null;
    private root: ShadowRoot | null = null;
    private onClose: (() => void) | null = null;
    private bannerHost: HTMLElement | null = null;
    /** What the shown screen is, so a countdown updates it in place. */
    private shownKey = '';

    constructor(private readonly o: ScreensOptions) {}

    get showing(): boolean {
        return this.host !== null;
    }

    /** Show `view`; the header's Close (whole window only) calls `onClose`. */
    show(view: ScreenView, onClose?: () => void): void {
        this.onClose = onClose ?? null;
        const container = this.o.container();
        const inPage = !!container?.isConnected;
        if (!this.host || (inPage ? this.host.parentElement !== container : this.host.parentElement !== document.body)) {
            this.remove();
            this.host = document.createElement('div');
            this.host.setAttribute('role', 'dialog');
            this.host.setAttribute('aria-modal', inPage ? 'false' : 'true');
            this.host.className = inPage ? 'in-page' : 'page-mode';
            if (this.o.theme) {
                for (const [k, v] of Object.entries(themeProperties(this.o.theme))) this.host.style.setProperty(k, v);
                this.host.classList.add(...themeClasses(this.o.theme));
            }
            this.root = this.host.attachShadow({ mode: 'open' });
            (inPage ? container! : document.body).append(this.host);
            this.shownKey = '';
        }
        // The same screen again (a countdown): change its words in place, so
        // nothing flickers and focus stays where the person left it.
        const key = [view.art, view.title, ...(view.actions ?? []).map((a) => a.label), ...(view.links ?? []).map((l) => l.label)].join('|');
        if (key === this.shownKey && this.update(view)) return;
        this.shownKey = key;
        this.render(view, inPage);
    }

    /** Update the words of the shown screen; false when its shape changed. */
    private update(v: ScreenView): boolean {
        const root = this.root;
        if (!root) return false;
        const heading = root.querySelector('.screen-heading');
        const text = root.querySelector('.screen-text');
        const values = Array.from(root.querySelectorAll('.screen-fact-value'));
        const status = root.querySelector('.screen-status');
        if (!heading || !!text !== !!v.text || values.length !== (v.facts?.length ?? 0) || !!status !== !!v.status) return false;
        heading.textContent = v.heading;
        if (text) text.textContent = v.text;
        values.forEach((el, i) => { el.textContent = v.facts![i][1]; });
        if (status) status.textContent = v.status ?? '';
        return true;
    }

    /** Remove the screen, if any. */
    hide(): void {
        this.onClose = null;
        this.remove();
    }

    /** A thin banner at the top of the window that leaves the page usable;
     *  null removes it. */
    banner(text: string | null, action?: ScreenLink): void {
        if (!text) {
            this.bannerHost?.remove();
            this.bannerHost = null;
            return;
        }
        if (!this.bannerHost) {
            this.bannerHost = document.createElement('div');
            this.bannerHost.setAttribute('role', 'status');
            const s = this.bannerHost.style;
            s.position = 'fixed'; s.top = '12px'; s.left = '50%'; s.transform = 'translateX(-50%)';
            s.zIndex = '2147483646'; s.maxWidth = 'calc(100% - 24px)';
            document.body.append(this.bannerHost);
        }
        const root = this.bannerHost.shadowRoot ?? this.bannerHost.attachShadow({ mode: 'open' });
        root.replaceChildren(
            el('style', null, BANNER_CSS),
            el('div', { className: 'bar' },
                el('span', { className: 'dot' }),
                el('span', { className: 'mark', trustedHtml: ICON_LOGO }),
                el('span', { className: 'msg' }, text),
                action ? el('button', { type: 'button', className: 'act', onClick: action.run }, action.label) : null,
            ),
        );
    }

    private remove(): void {
        this.shownKey = '';
        this.host?.remove();
        this.host = null;
        this.root = null;
    }

    private render(v: ScreenView, inPage: boolean): void {
        const app = this.o.appName;
        const appDisplay = this.o.app?.displayName || app;
        const icon = Object.prototype.hasOwnProperty.call(ILLUSTRATIONS, v.art) ? ILLUSTRATIONS[v.art] : ICON_ILLUS_SECURE_CHANNEL;
        const page = el('div', { className: 'page', tabindex: '-1', style: 'outline:none' },
            inPage ? null : el('div', { className: 'gate-header' },
                this.o.app?.logoUrl && /^https:\/\//.test(this.o.app.logoUrl)
                    ? el('img', { className: 'gate-header-applogo', src: this.o.app.logoUrl, alt: '' })
                    : el('div', { className: 'gate-header-logo', trustedHtml: ICON_LOGO }),
                el('span', { className: 'gate-header-brand' }, appDisplay),
                el('span', { className: 'gate-seal' },
                    el('span', { className: 'gate-seal-logo', trustedHtml: ICON_LOGO }),
                    el('span', { className: 'gate-seal-text' }, word('secured-by', app, this.o.texts), el('strong', null, 'Privasys ID')),
                ),
                this.onClose ? el('button', { type: 'button', className: 'gate-close', onClick: () => this.onClose?.() },
                    el('span', { className: 'gate-close-x' }, '✕'),
                    word('close', app, this.o.texts),
                ) : null,
            ),
            el('div', { className: 'brand-panel' },
                el('div', { className: 'pitch-body' },
                    el('h1', { className: 'pitch-title' }, v.title),
                    el('p', { className: 'pitch-desc' }, v.description),
                    v.bullets.length ? el('ul', { className: 'pitch-bullets' },
                        ...v.bullets.map((b) => el('li', { className: 'pitch-bullet' },
                            el('span', { className: 'pitch-check', trustedHtml: ICON_PITCH_TICK }),
                            b,
                        )),
                    ) : null,
                ),
            ),
            el('div', { className: 'auth-panel auth-panel--centered' },
                el('p', { className: 'gate-request' }, el('strong', null, appDisplay), ` ${v.request}`),
                el('div', { className: 'screen-illus', trustedHtml: icon }),
                el('h2', { className: 'screen-heading' }, v.heading),
                v.text ? el('p', { className: 'screen-text' }, v.text) : null,
                v.steps?.length ? el('div', { className: 'steps screen-steps' },
                    ...v.steps.map(([label, st]) => el('div', { className: `step${st === 'done' ? ' done' : st === 'now' ? ' active' : ''}` },
                        el('span', { className: 'step-icon' }, st === 'done' ? '✓' : st === 'now' ? '•' : '○'),
                        label,
                    )),
                ) : null,
                v.facts?.length ? el('div', { className: 'screen-facts' },
                    ...v.facts.map(([label, value]) => el('div', { className: 'screen-fact' },
                        el('span', { className: 'screen-fact-label' }, label),
                        el('span', { className: 'screen-fact-value' }, value),
                    )),
                ) : null,
                v.actions?.length ? el('div', { className: 'screen-actions' },
                    ...v.actions.map((a, i) => el('button', { type: 'button', className: `btn-provider${i === 0 ? ' primary' : ''}`, onClick: a.run },
                        a.wallet ? el('span', { trustedHtml: ICON_LOGO }) : null,
                        el('span', { className: 'btn-label' }, a.label),
                        a.hint ? el('span', { className: 'btn-hint' }, a.hint) : null,
                    )),
                ) : null,
                v.links?.length ? el('div', { className: 'screen-links' },
                    ...v.links.map((l) => el('button', { type: 'button', className: 'link-btn', onClick: l.run }, l.label)),
                ) : null,
                v.status ? el('p', { className: 'screen-status', role: 'status' }, v.status) : null,
            ),
            (this.o.legal === false || inPage) ? null : el('div', { className: 'footer' },
                'By continuing, you agree to the ',
                el('a', { href: 'https://privasys.org/legal/terms', target: '_blank', rel: 'noopener', className: 'link-btn', style: 'font-size:inherit' }, 'Terms of Service'),
                ' and ',
                el('a', { href: 'https://privasys.org/legal/privacy', target: '_blank', rel: 'noopener', className: 'link-btn', style: 'font-size:inherit' }, 'Privacy Policy'),
                '.',
            ),
        );
        const css = MODAL_CSS + SCREEN_CSS + (this.o.theme ? themeStylesheet(this.o.theme) : '');
        this.root!.replaceChildren(el('style', null, css), page);
        // Focus moves into the screen (a dialog), not onto a button.
        page.focus({ preventScroll: true });
    }
}

// The gate's pitch tick, as an own constant of this module.
const ICON_PITCH_TICK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5L20 7"/></svg>';

const BANNER_CSS = /* css */ `
.bar { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 12px; background: #fff; border: 1px solid #E2E8F0; box-shadow: 0 6px 20px rgba(15,23,42,0.12); font: 13px Inter, -apple-system, 'Segoe UI', sans-serif; color: #0F172A; }
.dot { width: 14px; height: 14px; border: 2px solid rgba(0,0,0,0.08); border-top-color: #0F172A; border-radius: 50%; animation: spin 0.8s linear infinite; flex-shrink: 0; }
.mark { width: 15px; height: 15px; display: block; flex-shrink: 0; }
.mark svg { width: 100%; height: 100%; display: block; }
.act { margin-left: 4px; border: 1px solid #0F172A; background: #0F172A; color: #fff; border-radius: 999px; padding: 4px 12px; font: inherit; font-weight: 600; cursor: pointer; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .dot { animation: none; border-top-color: #94A3B8; } }
@media (prefers-color-scheme: dark) { .bar { background: #1E293B; border-color: rgba(255,255,255,0.1); color: #F1F5F9; } .act { background: #F1F5F9; color: #0F172A; border-color: #F1F5F9; } }
`;
