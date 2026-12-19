import { useFocusEffect, useIsFocused } from '@react-navigation/native';
import Ionicons from '@expo/vector-icons/Ionicons';
import { CameraView, CameraType, useCameraPermissions, BarcodeScanningResult } from 'expo-camera';
import { useRouter } from 'expo-router';
import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Pressable, StyleSheet } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { Text, View, usePalette, type Palette } from '@/components/Themed';
import { pairingScanned } from '@/services/add-device-intent';
import { parsePairingLink } from '@/services/devices';
import { useTranslation } from 'react-i18next';

export default function TabScanScreen() {
    const { t } = useTranslation();
    const router = useRouter();
    const insets = useSafeAreaInsets();
    const p = usePalette();
    const styles = useMemo(() => makeStyles(p), [p]);
    const [facing] = useState<CameraType>('back');
    const [permission, requestPermission] = useCameraPermissions();
    const [rerenderTrigger, setRerenderTrigger] = useState(0);
    const navigating = useRef(false);
    const [cameraKey, setCameraKey] = useState(0);
    // The scanner stays mounted under the screen a scan opens (a sign-in, an
    // approval), and a mounted camera keeps running: the camera indicator
    // stayed on long after the scan. The camera exists only while this screen
    // is the one shown.
    const focused = useIsFocused();

    useFocusEffect(
        useCallback(() => {
            navigating.current = false;
            setCameraKey(k => k + 1);
        }, [])
    );

    useEffect(() => {
        (async () => {
            if (!permission) {
                const { status } = await requestPermission();
                if (status !== 'granted') {
                    console.warn('Camera permission not granted');
                }
            } else if (!permission.granted && permission.canAskAgain) {
                const { status } = await requestPermission();
                if (status !== 'granted') {
                    console.warn('Camera permission not granted');
                }
            }
        })();
    }, [permission, requestPermission]);

    if (!permission) {
        // Camera permissions are still loading.
        return <View />;
    }

    if (!permission.granted) {
        // Camera permissions are not granted yet.
        return (
            <View style={styles.container}>
                <Text style={styles.infoText}>We need your permission to show the camera.</Text>
                {permission.canAskAgain ? (
                    <>
                        <Text style={styles.infoText}>
                            Click the button below to grant permission to Privasys Wallet.
                        </Text>
                        <Text
                            style={styles.cameraAskButton}
                            onPress={async () => {
                                const { status } = await requestPermission();
                                if (status !== 'granted') {
                                    console.warn('Camera permission not granted');
                                }
                                setRerenderTrigger(rerenderTrigger + 1);
                            }}
                        >
                            Allow camera
                        </Text>
                    </>
                ) : (
                    <Text style={styles.infoText}>
                        You will need to go to your device settings to grant camera permission for
                        Privasys Wallet.
                    </Text>
                )}
            </View>
        );
    }

    const handleBarcode = (result: BarcodeScanningResult) => {
        if (navigating.current) return;
        if (result.type === 'qr') {
            // Helper: decode a base64url string to UTF-8
            const decodeB64Url = (s: string): string | null => {
                try {
                    let padded = s.replace(/-/g, '+').replace(/_/g, '/');
                    while (padded.length % 4 !== 0) padded += '=';
                    return atob(padded);
                } catch {
                    return null;
                }
            };

            // Helper: try to route a parsed JSON payload
            const routePayload = (json: string): boolean => {
                try {
                    const parsed = JSON.parse(json);

                    // Single-app payload: { origin, sessionId, rpId, brokerUrl }
                    if (parsed.origin && parsed.sessionId && parsed.rpId) {
                        navigating.current = true;
                        router.push({
                            pathname: '/connect',
                            params: { payload: json }
                        });
                        return true;
                    }
                } catch {
                    // Not valid JSON
                }
                return false;
            };

            // 1. Try raw JSON payload (backward-compatible)
            if (routePayload(result.data)) return;

            // 2. One approval for a list of vault operations.
            const vaultBatch =
                /^privasys-wallet(?:-dev|-preview)?:\/\/vault-approvals\?(?:[^#]*&)?batch_id=([A-Za-z0-9_-]{43})(?:[&#]|$)/.exec(
                    result.data,
                );
            if (vaultBatch) {
                navigating.current = true;
                router.push({ pathname: '/vault-approvals', params: { batch_id: vaultBatch[1], source: 'qr' } });
                return;
            }

            // 2. Vault approval: the QR the CLI and the IdP approval page show,
            //    privasys-wallet[-dev|-preview]://vault-approvals?vault_op=<cap>.
            //    Matched as text: "vault-approvals" is the URL host here, not
            //    a path, and React Native's URL is unreliable on custom schemes.
            const vaultApproval =
                /^privasys-wallet(?:-dev|-preview)?:\/\/vault-approvals\?(?:[^#]*&)?vault_op=([^&#]+)/.exec(
                    result.data,
                );
            if (vaultApproval) {
                let vaultOp: string | null = null;
                try {
                    vaultOp = decodeURIComponent(vaultApproval[1]);
                } catch {
                    // Malformed escape: not one of ours.
                }
                if (vaultOp) {
                    navigating.current = true;
                    router.push({
                        pathname: '/vault-approvals',
                        params: { vault_op: vaultOp, source: 'qr' },
                    });
                    return;
                }
            }

            // 1b. The account-deletion page's code, shown on a computer: the
            //     same hand-over the phone's Camera makes through the
            //     universal link.
            const deletion = /^https:\/\/privasys\.id\/account\/delete\/confirm\/?\?(?:[^#]*&)?r=([A-Za-z0-9_-]{8,128})(?:[&#]|$)/.exec(
                result.data,
            );
            if (deletion) {
                navigating.current = true;
                router.replace({ pathname: '/account/delete/confirm', params: { r: deletion[1] } });
                return;
            }

            // 2a. The code a new phone of the holder shows: send this wallet to it,
            //     after the holder confirms on the next screen. Handed over in
            //     memory, never as route parameters, which a link from outside
            //     can set too; kept only inside a started "Add a device"
            //     (services/add-device-intent), else the next screen refuses.
            const pair = parsePairingLink(result.data);
            if (pair) {
                navigating.current = true;
                pairingScanned(pair);
                router.replace('/device-send');
                return;
            }

            // 2b. A guardian code, shown on a guardian's phone, or a guardian
            //     invitation link: both open the recovery screen, which asks
            //     before anything is added or accepted.
            const guardianLink =
                /^privasys-wallet(?:-dev|-preview)?:\/\/account-recovery\?(?:[^#]*&)?(guardian|invite)=([^&#]+)/.exec(
                    result.data,
                );
            if (guardianLink) {
                let value: string | null = null;
                try {
                    value = decodeURIComponent(guardianLink[2]);
                } catch {
                    // Malformed escape: not one of ours.
                }
                if (value) {
                    navigating.current = true;
                    // navigate, not push: the recovery screen that opened the
                    // scanner is still underneath, and gets the code there.
                    router.navigate({ pathname: '/account-recovery', params: { [guardianLink[1]]: value } });
                    return;
                }
            }

            // 3. Try universal link URL.
            //    Short form: https://privasys.id/scp?v=1&s=<sid>&h=<pin>&r=<host>
            //                — descriptor is fetched from the relay.
            //    Long form:  https://privasys.id/scp?p=<base64url(JSON)>
            //                — full descriptor in the URL (legacy).
            try {
                const url = new URL(result.data);
                if (url.pathname.startsWith('/scp')) {
                    const v = url.searchParams.get('v');
                    const s = url.searchParams.get('s');
                    const h = url.searchParams.get('h');
                    if (v && s && h) {
                        // Hand off to the /scp route, which handles fetch +
                        // hash verification and then redirects to /connect.
                        navigating.current = true;
                        const params: Record<string, string> = { v, s, h };
                        const r = url.searchParams.get('r');
                        if (r) params.r = r;
                        router.push({ pathname: '/scp', params });
                        return;
                    }
                    const b64 = url.searchParams.get('p');
                    if (b64) {
                        const json = decodeB64Url(b64);
                        if (json && routePayload(json)) return;
                    }
                }
            } catch {
                // Not a valid URL
            }
        }
    };

    return (
        <View style={styles.container}>
            {focused && <CameraView
                key={cameraKey}
                style={styles.camera}
                facing={facing}
                autofocus="on"
                onBarcodeScanned={handleBarcode}
                barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
            />}
            <Pressable
                style={[styles.closeButton, { top: insets.top + 12 }]}
                onPress={() => {
                    if (router.canGoBack()) router.back();
                    else router.replace('/(tabs)');
                }}
                accessibilityLabel={t('scan.close')}
                hitSlop={12}
            >
                <Ionicons name="close" size={26} color="#FFFFFF" />
            </Pressable>
        </View>
    );
}

const makeStyles = (p: Palette) => StyleSheet.create({
    container: { flex: 1, alignItems: 'center', justifyContent: 'center' },
    closeButton: {
        position: 'absolute',
        left: 16,
        width: 40,
        height: 40,
        borderRadius: 20,
        backgroundColor: 'rgba(0,0,0,0.55)',
        alignItems: 'center',
        justifyContent: 'center'
    },
    infoText: {
        fontSize: 17,
        lineHeight: 24,
        paddingHorizontal: 100,
        paddingBottom: 30,
        textAlign: 'center'
    },
    cameraAskButton: {
        backgroundColor: p.action,
        borderRadius: 8,
        color: 'white',
        fontSize: 17,
        lineHeight: 24,
        paddingHorizontal: 20,
        paddingVertical: 10,
        textAlign: 'center'
    },
    message: { textAlign: 'center', paddingBottom: 10 },
    camera: { flex: 1, flexGrow: 1, width: '100%' },
    buttonContainer: { flex: 1, flexDirection: 'row', backgroundColor: 'transparent', margin: 64 },
    button: { flex: 1, alignSelf: 'flex-end', alignItems: 'center' },
    text: { fontSize: 24, fontWeight: 'bold', color: 'white' }
});
