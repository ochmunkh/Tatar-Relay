package relay;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.RawEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;

import java.awt.Component;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static relay.RelayHttpRequestEditor.headersOf;
import static relay.RelayHttpRequestEditor.hostOf;
import static relay.RelayHttpRequestEditor.pathOf;
import static relay.RelayHttpRequestEditor.utf8;

/**
 * The "Tatar Relay" tab shown on the RESPONSE side of message editors
 * (Repeater, Proxy history, etc.).
 *
 * setRequestResponse: decrypt the response body via the bridge ("response"
 *                     channel) in the background and show plaintext JSON.
 * getResponse:        re-encrypt the (possibly edited) plaintext and return a
 *                     response with the new wire body; host/path go along so
 *                     the core re-checks profile scope on this re-seal too,
 *                     the same as the request editor and the Intruder seal
 *                     path (parity: an edited response is not a scope-check
 *                     blind spot).
 * On any bridge/pipeline failure the original response is passed through and a
 * reason is shown — Burp never breaks a response because of us.
 *
 * Mirror of RelayHttpRequestEditor; the only differences are the channel name
 * ("response"), the message side it reads/writes, and enablement.
 */
public class RelayHttpResponseEditor implements ExtensionProvidedHttpResponseEditor {

    private final MontoyaApi api;
    private final BridgeClient bridge;
    private final String profile;
    private final RawEditor editor;
    private final AsyncDecrypt async = new AsyncDecrypt();

    private volatile HttpRequestResponse current;
    private volatile String ctxToken;

    public RelayHttpResponseEditor(MontoyaApi api, BridgeClient bridge, String profile) {
        this.api = api;
        this.bridge = bridge;
        this.profile = profile;
        this.editor = api.userInterface().createRawEditor();
    }

    @Override
    public boolean isEnabledFor(HttpRequestResponse requestResponse) {
        return requestResponse != null
                && requestResponse.response() != null
                && requestResponse.response().body().length() > 0;
    }

    @Override
    public void setRequestResponse(HttpRequestResponse requestResponse) {
        this.current = requestResponse;
        this.ctxToken = null;
        editor.setEditable(false);
        editor.setContents(utf8("// Tatar Relay: decrypting..."));

        final byte[] wire = requestResponse.response().body().getBytes();
        final String host = hostOf(requestResponse);
        final String path = pathOf(requestResponse);

        final Map<String, String> headers = headersOf(requestResponse.response().headers());

        async.submit(() -> bridge.decryptBytes(profile, "response", wire, host, path, headers), r -> {
            if (r.error == null) {
                ctxToken = r.ctxToken;
                editor.setContents(utf8(r.plaintextText));
                editor.setEditable(true);
            } else {
                editor.setContents(utf8(
                        "// Tatar Relay could not decrypt this response:\n// " + r.error
                                + "\n// (does the profile have a 'response' pipeline and the key set?)"));
            }
        });
    }

    @Override
    public HttpResponse getResponse() {
        String token = ctxToken;
        HttpRequestResponse rr = current;
        if (token == null || !editor.isModified()) {
            return rr.response();
        }
        try {
            String edited = new String(editor.getContents().getBytes(), StandardCharsets.UTF_8);
            BridgeClient.EncryptResult er = bridge.encryptFull(token, edited, hostOf(rr), pathOf(rr));
            byte[] wire = Base64.getDecoder().decode(er.wireBase64);
            HttpResponse out = rr.response().withBody(ByteArray.byteArray(wire));
            // Class C: write the freshly resealed header ciphertexts back onto
            // the outgoing response (parity with the request editor above).
            if (er.headers != null) {
                for (Map.Entry<String, String> e : er.headers.entrySet()) {
                    out = out.withUpdatedHeader(e.getKey(), e.getValue());
                }
            }
            return out;
        } catch (Exception e) {
            api.logging().logToError("[tatar-relay] response re-encrypt failed, sending original: " + e.getMessage());
            return rr.response();
        }
    }

    @Override
    public boolean isModified() {
        return editor.isModified();
    }

    @Override
    public String caption() {
        return "Tatar Relay 🔓";
    }

    @Override
    public Component uiComponent() {
        return editor.uiComponent();
    }

    @Override
    public Selection selectedData() {
        return editor.selection().isPresent() ? editor.selection().get() : null;
    }
}
