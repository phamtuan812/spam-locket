/*
 * Frida Android instrumentation hooks for local MuMuPlayer traffic & AppCheck capture.
 * - SSL/TLS pinning bypass (Conscrypt TrustManagerImpl, SSLContext, dynamic OkHttp3 CertificatePinner, NetworkSecurityConfig)
 * - HTTP request/response tracing (OkHttp3 RealCall/Builder/Chain, HttpURLConnection)
 * - Optional FirebaseAppCheck token extraction (R8/ProGuard-resilient)
 *
 * Every hook is isolated in its own try/catch so missing/obfuscated classes never crash the app.
 */

"use strict";

(function () {
    if (typeof Java === "undefined" || !Java.available) {
        return;
    }

    var MAX_BODY_BYTES = 131072;
    var connState = {};
    var seenCalls = {};

    function safeSend(payload) {
        try {
            send(payload);
        } catch (_) {}
    }

    function reportStatus(hookName, ok, detail, status) {
        safeSend({
            type: "hook_status",
            hook: hookName,
            ok: !!ok,
            status: status ? String(status) : (ok ? "hooked" : "error"),
            detail: detail ? String(detail) : "",
            url: "",
            method: "",
            headers: {},
            body: null,
            token: "",
            ttl: null
        });
    }

    function truncateString(str) {
        if (str === null || str === undefined) {
            return null;
        }
        var s = String(str);
        if (s.length > MAX_BODY_BYTES) {
            return s.slice(0, MAX_BODY_BYTES);
        }
        return s;
    }

    Java.perform(function () {
        var SystemCls = null;
        try {
            SystemCls = Java.use("java.lang.System");
        } catch (_) {}

        function objId(obj) {
            if (!obj || !SystemCls) {
                return null;
            }
            try {
                return Number(SystemCls.identityHashCode(obj));
            } catch (_) {
                return null;
            }
        }

        // -------------------------------------------------------------------
        // 1. SSL/TLS Pinning & TrustManager Bypass
        // -------------------------------------------------------------------

        // 1a. Android Conscrypt TrustManagerImpl
        try {
            var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
            var ArrayList = Java.use("java.util.ArrayList");

            try {
                TrustManagerImpl.verifyChain.implementation = function (
                    untrustedChain,
                    trustAnchorChain,
                    host,
                    clientAuth,
                    ocspData,
                    tlsSctData
                ) {
                    return untrustedChain;
                };
            } catch (_) {}

            try {
                TrustManagerImpl.checkTrustedRecursive.implementation = function () {
                    return ArrayList.$new();
                };
            } catch (_) {}

            try {
                TrustManagerImpl.checkServerTrusted.overload(
                    "[Ljava.security.cert.X509Certificate;",
                    "java.lang.String",
                    "java.lang.String"
                ).implementation = function (chain, authType, host) {
                    return ArrayList.$new();
                };
            } catch (_) {}

            try {
                TrustManagerImpl.checkServerTrusted.overload(
                    "[Ljava.security.cert.X509Certificate;",
                    "java.lang.String",
                    "javax.net.ssl.SSLEngine"
                ).implementation = function (chain, authType, engine) {
                    return ArrayList.$new();
                };
            } catch (_) {}

            reportStatus("TrustManagerImpl", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("TrustManagerImpl", false, e, "error");
        }

        // 1b. Conscrypt Platform / CertPinManager
        try {
            var Platform = Java.use("com.android.org.conscrypt.Platform");
            try {
                Platform.checkServerTrusted.overload(
                    "javax.net.ssl.X509TrustManager",
                    "[Ljava.security.cert.X509Certificate;",
                    "java.lang.String",
                    "com.android.org.conscrypt.AbstractConscryptSocket"
                ).implementation = function () {};
            } catch (_) {}
            try {
                Platform.checkServerTrusted.overload(
                    "javax.net.ssl.X509TrustManager",
                    "[Ljava.security.cert.X509Certificate;",
                    "java.lang.String",
                    "com.android.org.conscrypt.ConscryptEngine"
                ).implementation = function () {};
            } catch (_) {}
            reportStatus("ConscryptPlatform", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("ConscryptPlatform", false, e, "error");
        }

        // 1c. Android NetworkSecurityTrustManager (Android 7..15)
        try {
            var NetworkSecurityTrustManager = Java.use(
                "android.security.net.config.NetworkSecurityTrustManager"
            );
            var nstmOverloads = NetworkSecurityTrustManager.checkServerTrusted.overloads;
            for (var i = 0; i < nstmOverloads.length; i++) {
                (function (ov) {
                    ov.implementation = function () {
                        if (ov.returnType && ov.returnType.className === "java.util.List") {
                            return Java.use("java.util.ArrayList").$new();
                        }
                    };
                })(nstmOverloads[i]);
            }
            reportStatus("NetworkSecurityTrustManager", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("NetworkSecurityTrustManager", false, e, "error");
        }

        // 1d. javax.net.ssl.SSLContext.init with custom permissive X509TrustManager
        try {
            var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
            var SSLContext = Java.use("javax.net.ssl.SSLContext");

            var PermissiveTrustManager = Java.registerClass({
                name: "com.pvta.spamlocket.capture.PermissiveTrustManager",
                implements: [X509TrustManager],
                methods: {
                    checkClientTrusted: function (chain, authType) {},
                    checkServerTrusted: function (chain, authType) {},
                    getAcceptedIssuers: function () {
                        return [];
                    }
                }
            });

            var permissiveTMs = [PermissiveTrustManager.$new()];
            SSLContext.init.overload(
                "[Ljavax.net.ssl.KeyManager;",
                "[Ljavax.net.ssl.TrustManager;",
                "java.security.SecureRandom"
            ).implementation = function (km, tm, sr) {
                this.init(km, permissiveTMs, sr);
            };
            reportStatus("SSLContext", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("SSLContext", false, e, "error");
        }

        // 1e. OkHttp3 CertificatePinner (R8/ProGuard-resilient dynamic method scan)
        var CertificatePinnerCls = null;
        try {
            CertificatePinnerCls = Java.use("okhttp3.CertificatePinner");
            var cpMethods = CertificatePinnerCls.class.getDeclaredMethods();
            var bypassedCount = 0;

            for (var mIdx = 0; mIdx < cpMethods.length; mIdx++) {
                try {
                    var reflMethod = cpMethods[mIdx];
                    var mName = String(reflMethod.getName());
                    var retName = String(reflMethod.getReturnType().getName());
                    if (retName !== "void") {
                        continue;
                    }
                    var pTypes = reflMethod.getParameterTypes();
                    if (pTypes.length !== 2) {
                        continue;
                    }
                    var t0 = String(pTypes[0].getName());
                    var t1 = String(pTypes[1].getName());
                    if (
                        t0 === "java.lang.String" &&
                        (t1 === "java.util.List" ||
                            t1 === "[Ljava.security.cert.Certificate;" ||
                            t1.indexOf("Function0") !== -1)
                    ) {
                        if (CertificatePinnerCls[mName]) {
                            CertificatePinnerCls[mName].overload(t0, t1).implementation = function () {
                                return;
                            };
                            bypassedCount++;
                        }
                    }
                } catch (_) {}
            }

            if (bypassedCount === 0) {
                try {
                    if (CertificatePinnerCls.check && CertificatePinnerCls.check.overloads) {
                        var pinnerOvs = CertificatePinnerCls.check.overloads;
                        for (var j = 0; j < pinnerOvs.length; j++) {
                            pinnerOvs[j].implementation = function () {};
                            bypassedCount++;
                        }
                    }
                } catch (_) {}
            }

            if (bypassedCount > 0) {
                reportStatus(
                    "OkHttpCertificatePinner",
                    true,
                    "bypassed (" + bypassedCount + " methods)",
                    "bypassed"
                );
            } else {
                reportStatus(
                    "OkHttpCertificatePinner",
                    true,
                    "skipped (no matching check methods)",
                    "skipped"
                );
            }
        } catch (e) {
            reportStatus("OkHttpCertificatePinner", true, "skipped: " + e, "skipped");
        }

        // 1f. OkHttp3 Builder: force CertificatePinner.DEFAULT + permissive HostnameVerifier
        try {
            var OkHttpBuilder = Java.use("okhttp3.OkHttpClient$Builder");
            var HostnameVerifier = Java.use("javax.net.ssl.HostnameVerifier");
            var PermissiveHostnameVerifier = Java.registerClass({
                name: "com.pvta.spamlocket.capture.PermissiveHostnameVerifier",
                implements: [HostnameVerifier],
                methods: {
                    verify: function (hostname, session) {
                        return true;
                    }
                }
            });
            var hvInstance = PermissiveHostnameVerifier.$new();

            var defaultPinner = null;
            try {
                if (CertificatePinnerCls && CertificatePinnerCls.DEFAULT) {
                    defaultPinner = CertificatePinnerCls.DEFAULT.value;
                }
            } catch (_) {}

            try {
                OkHttpBuilder.certificatePinner.implementation = function (pinner) {
                    if (defaultPinner !== null) {
                        return this.certificatePinner(defaultPinner);
                    }
                    return this;
                };
            } catch (_) {}

            try {
                OkHttpBuilder.hostnameVerifier.implementation = function (verifier) {
                    return this.hostnameVerifier(hvInstance);
                };
            } catch (_) {}

            reportStatus("OkHttpBuilder", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("OkHttpBuilder", false, e, "error");
        }

        // 1g. HttpsURLConnection default/instance HostnameVerifier
        try {
            var HttpsURLConnection = Java.use("javax.net.ssl.HttpsURLConnection");
            var HttpsHV = Java.use("javax.net.ssl.HostnameVerifier");
            var AllowAllHV = Java.registerClass({
                name: "com.pvta.spamlocket.capture.AllowAllHostnameVerifier",
                implements: [HttpsHV],
                methods: {
                    verify: function (hostname, session) {
                        return true;
                    }
                }
            });
            var allowAll = AllowAllHV.$new();
            try {
                HttpsURLConnection.setDefaultHostnameVerifier.implementation = function (v) {
                    return this.setDefaultHostnameVerifier(allowAll);
                };
            } catch (_) {}
            try {
                HttpsURLConnection.setHostnameVerifier.implementation = function (v) {
                    return this.setHostnameVerifier(allowAll);
                };
            } catch (_) {}
            reportStatus("HttpsURLConnection", true, "bypassed", "bypassed");
        } catch (e) {
            reportStatus("HttpsURLConnection", false, e, "error");
        }

        // -------------------------------------------------------------------
        // 2. OkHttp3 Request & Response Capture (RealCall + optional Chain)
        // -------------------------------------------------------------------
        function extractOkHttpRequestData(req) {
            var info = {
                url: "",
                method: "GET",
                headers: {},
                body: null
            };
            if (!req) {
                return info;
            }

            try {
                info.url = req.url().toString();
            } catch (_) {
                try {
                    if (req.url && req.url.value) {
                        info.url = req.url.value.toString();
                    }
                } catch (_2) {}
            }

            try {
                info.method = String(req.method());
            } catch (_) {
                try {
                    if (req.method && req.method.value) {
                        info.method = String(req.method.value);
                    }
                } catch (_2) {}
            }

            try {
                var hdrs = null;
                try {
                    hdrs = req.headers();
                } catch (_) {
                    if (req.headers && req.headers.value) {
                        hdrs = req.headers.value;
                    }
                }
                if (hdrs) {
                    var count = hdrs.size();
                    for (var idx = 0; idx < count; idx++) {
                        var name = String(hdrs.name(idx));
                        var value = String(hdrs.value(idx));
                        info.headers[name] = value;
                    }
                }
            } catch (_) {}

            try {
                var reqBody = null;
                try {
                    reqBody = req.body();
                } catch (_) {
                    if (req.body && req.body.value) {
                        reqBody = req.body.value;
                    }
                }
                if (reqBody !== null) {
                    var isOneShot = false;
                    var isDuplex = false;
                    try {
                        isOneShot = !!reqBody.isOneShot();
                    } catch (_) {}
                    try {
                        isDuplex = !!reqBody.isDuplex();
                    } catch (_) {}
                    var contentLen = -1;
                    try {
                        contentLen = reqBody.contentLength();
                    } catch (_) {}
                    if (!isOneShot && !isDuplex && contentLen <= MAX_BODY_BYTES) {
                        var Buffer = Java.use("okio.Buffer");
                        var buf = Buffer.$new();
                        reqBody.writeTo(buf);
                        info.body = truncateString(buf.readUtf8());
                        buf.close();
                    }
                }
            } catch (_) {}

            return info;
        }

        function emitOkHttpRequest(req, callKey) {
            if (callKey !== null && callKey !== undefined) {
                if (seenCalls[callKey]) {
                    return;
                }
                seenCalls[callKey] = true;
            }
            var info = extractOkHttpRequestData(req);
            if (info.url) {
                safeSend({
                    type: "http_request",
                    url: info.url,
                    method: info.method,
                    headers: info.headers,
                    body: info.body,
                    token: info.headers["X-Firebase-AppCheck"] || info.headers["x-firebase-appcheck"] || "",
                    ttl: null
                });
            }
        }

        function emitOkHttpResponse(req, resp) {
            if (!req || !resp) {
                return;
            }
            var info = extractOkHttpRequestData(req);
            if (!info.url) {
                return;
            }
            var statusCode = null;
            var respBody = null;
            try {
                statusCode = Number(resp.code());
            } catch (_) {}
            try {
                var peek = resp.peekBody(MAX_BODY_BYTES);
                if (peek) {
                    respBody = truncateString(peek.string());
                }
            } catch (_) {}

            safeSend({
                type: "http_response",
                url: info.url,
                method: info.method,
                headers: info.headers,
                body: info.body,
                status_code: statusCode,
                response: respBody,
                token: info.headers["X-Firebase-AppCheck"] || info.headers["x-firebase-appcheck"] || "",
                ttl: null
            });
        }

        try {
            var RealCall = Java.use("okhttp3.internal.connection.RealCall");
            try {
                RealCall.execute.implementation = function () {
                    var req = null;
                    try {
                        req = this.request();
                        emitOkHttpRequest(req, objId(this));
                    } catch (_) {}
                    var resp = this.execute();
                    try {
                        emitOkHttpResponse(req, resp);
                    } catch (_) {}
                    return resp;
                };
            } catch (_) {}
            try {
                RealCall.enqueue.implementation = function (cb) {
                    try {
                        emitOkHttpRequest(this.request(), objId(this));
                    } catch (_) {}
                    return this.enqueue(cb);
                };
            } catch (_) {}
            try {
                if (RealCall["getResponseWithInterceptorChain$okhttp"]) {
                    RealCall["getResponseWithInterceptorChain$okhttp"].implementation = function () {
                        var req = null;
                        try {
                            req = this.request();
                            emitOkHttpRequest(req, objId(this));
                        } catch (_) {}
                        var resp = this["getResponseWithInterceptorChain$okhttp"]();
                        try {
                            emitOkHttpResponse(req, resp);
                        } catch (_) {}
                        return resp;
                    };
                }
            } catch (_) {}
            reportStatus("OkHttpRealCall", true, "hooked", "hooked");
        } catch (e) {
            try {
                var LegacyRealCall = Java.use("okhttp3.RealCall");
                try {
                    LegacyRealCall.execute.implementation = function () {
                        var req = null;
                        try {
                            req = this.request();
                            emitOkHttpRequest(req, objId(this));
                        } catch (_) {}
                        var resp = this.execute();
                        try {
                            emitOkHttpResponse(req, resp);
                        } catch (_) {}
                        return resp;
                    };
                } catch (_) {}
                try {
                    LegacyRealCall.enqueue.implementation = function (cb) {
                        try {
                            emitOkHttpRequest(this.request(), objId(this));
                        } catch (_) {}
                        return this.enqueue(cb);
                    };
                } catch (_) {}
                reportStatus("OkHttpLegacyRealCall", true, "hooked", "hooked");
            } catch (e2) {
                reportStatus("OkHttpRealCall", true, "skipped: " + e + " / " + e2, "skipped");
            }
        }

        try {
            var Chain = Java.use("okhttp3.internal.http.RealInterceptorChain");
            if (Chain.proceed && Chain.proceed.overloads) {
                Chain.proceed.overload("okhttp3.Request").implementation = function (req) {
                    try {
                        emitOkHttpRequest(req, null);
                    } catch (_) {}
                    return this.proceed(req);
                };
                reportStatus("OkHttpInterceptorChain", true, "hooked", "hooked");
            } else {
                reportStatus(
                    "OkHttpInterceptorChain",
                    true,
                    "skipped (proceed R8-renamed)",
                    "skipped"
                );
            }
        } catch (e) {
            reportStatus("OkHttpInterceptorChain", true, "skipped: " + e, "skipped");
        }

        // -------------------------------------------------------------------
        // 3. HttpURLConnection Capture (used by Firebase Android SDKs)
        // -------------------------------------------------------------------
        try {
            var URLConnection = Java.use("java.net.URLConnection");
            var HttpURLConn = Java.use("java.net.HttpURLConnection");

            function getConnEntry(conn) {
                var id = objId(conn);
                if (id === null) {
                    id = String(conn);
                }
                if (!connState[id]) {
                    var urlStr = "";
                    try {
                        urlStr = conn.getURL().toString();
                    } catch (_) {}
                    connState[id] = {
                        url: urlStr,
                        method: "GET",
                        headers: {},
                        sent: false
                    };
                }
                return connState[id];
            }

            try {
                URLConnection.setRequestProperty.implementation = function (key, val) {
                    try {
                        var st = getConnEntry(this);
                        if (key !== null) {
                            st.headers[String(key)] = val !== null ? String(val) : "";
                        }
                    } catch (_) {}
                    return this.setRequestProperty(key, val);
                };
            } catch (_) {}

            try {
                URLConnection.addRequestProperty.implementation = function (key, val) {
                    try {
                        var st = getConnEntry(this);
                        if (key !== null) {
                            st.headers[String(key)] = val !== null ? String(val) : "";
                        }
                    } catch (_) {}
                    return this.addRequestProperty(key, val);
                };
            } catch (_) {}

            try {
                HttpURLConn.setRequestMethod.implementation = function (method) {
                    try {
                        var st = getConnEntry(this);
                        if (method !== null) {
                            st.method = String(method);
                        }
                    } catch (_) {}
                    return this.setRequestMethod(method);
                };
            } catch (_) {}

            function flushConn(conn) {
                try {
                    var id = objId(conn);
                    if (id === null) {
                        id = String(conn);
                    }
                    var st = connState[id];
                    if (st && !st.sent && st.url) {
                        st.sent = true;
                        var m = st.method;
                        try {
                            m = String(conn.getRequestMethod());
                        } catch (_) {}
                        safeSend({
                            type: "http_request",
                            url: st.url,
                            method: m,
                            headers: st.headers,
                            body: null,
                            token: st.headers["X-Firebase-AppCheck"] || st.headers["x-firebase-appcheck"] || "",
                            ttl: null
                        });
                    }
                } catch (_) {}
            }

            var hucClasses = [
                "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
                "com.android.okhttp.internal.huc.HttpsURLConnectionImpl",
                "java.net.HttpURLConnection"
            ];
            for (var cIdx = 0; cIdx < hucClasses.length; cIdx++) {
                try {
                    var HucCls = Java.use(hucClasses[cIdx]);
                    try {
                        HucCls.getResponseCode.implementation = function () {
                            flushConn(this);
                            return this.getResponseCode();
                        };
                    } catch (_) {}
                    try {
                        HucCls.getInputStream.implementation = function () {
                            flushConn(this);
                            return this.getInputStream();
                        };
                    } catch (_) {}
                } catch (_) {}
            }

            reportStatus("HttpURLConnection", true, "hooked", "hooked");
        } catch (e) {
            reportStatus("HttpURLConnection", false, e, "error");
        }

        // -------------------------------------------------------------------
        // 4. Optional FirebaseAppCheck Token & Listener Hooks (skipped silently if R8-obfuscated)
        // -------------------------------------------------------------------
        function emitAppCheckToken(tokenObj) {
            if (!tokenObj) {
                return;
            }
            try {
                var tok = String(tokenObj.getToken());
                if (!tok) {
                    return;
                }
                var ttlSec = null;
                try {
                    var expMs = Number(tokenObj.getExpireTimeMillis());
                    if (expMs > 0) {
                        ttlSec = Math.max(0, Math.floor((expMs - Date.now()) / 1000));
                    }
                } catch (_) {}
                safeSend({
                    type: "app_check",
                    url: "",
                    method: "",
                    headers: {},
                    body: null,
                    token: tok,
                    ttl: ttlSec
                });
            } catch (_) {}
        }

        try {
            var DefaultAppCheckToken = Java.use(
                "com.google.firebase.appcheck.internal.DefaultAppCheckToken"
            );
            var tokenMethods = ["constructFromRawToken", "createFromResponse"];
            for (var tIdx = 0; tIdx < tokenMethods.length; tIdx++) {
                try {
                    var tmName = tokenMethods[tIdx];
                    if (DefaultAppCheckToken[tmName] && DefaultAppCheckToken[tmName].overloads) {
                        var ovs = DefaultAppCheckToken[tmName].overloads;
                        for (var oIdx = 0; oIdx < ovs.length; oIdx++) {
                            (function (ov) {
                                ov.implementation = function () {
                                    var res = ov.apply(this, arguments);
                                    emitAppCheckToken(res);
                                    return res;
                                };
                            })(ovs[oIdx]);
                        }
                    }
                } catch (_) {}
            }
            reportStatus("DefaultAppCheckToken", true, "hooked", "hooked");
        } catch (e) {
            reportStatus("DefaultAppCheckToken", true, "skipped (obfuscated/absent)", "skipped");
        }

        try {
            var DefaultFirebaseAppCheck = Java.use(
                "com.google.firebase.appcheck.internal.DefaultFirebaseAppCheck"
            );
            try {
                DefaultFirebaseAppCheck.updateStoredToken.implementation = function (token) {
                    emitAppCheckToken(token);
                    return this.updateStoredToken(token);
                };
            } catch (_) {}

            try {
                var listenerMethods = ["addAppCheckListener", "onTokenChanged"];
                for (var lmIdx = 0; lmIdx < listenerMethods.length; lmIdx++) {
                    var lm = listenerMethods[lmIdx];
                    if (DefaultFirebaseAppCheck[lm] && DefaultFirebaseAppCheck[lm].overloads) {
                        var lOvs = DefaultFirebaseAppCheck[lm].overloads;
                        for (var lo = 0; lo < lOvs.length; lo++) {
                            (function (ov, name) {
                                ov.implementation = function () {
                                    if (name === "onTokenChanged" && arguments.length > 0) {
                                        emitAppCheckToken(arguments[0]);
                                    }
                                    return ov.apply(this, arguments);
                                };
                            })(lOvs[lo], lm);
                        }
                    }
                }
            } catch (_) {}

            reportStatus("DefaultFirebaseAppCheck", true, "hooked", "hooked");
        } catch (e) {
            reportStatus("DefaultFirebaseAppCheck", true, "skipped (obfuscated/absent)", "skipped");
        }

        try {
            var DefaultAppCheckTokenResult = Java.use(
                "com.google.firebase.appcheck.internal.DefaultAppCheckTokenResult"
            );
            try {
                DefaultAppCheckTokenResult.getToken.implementation = function () {
                    var tok = this.getToken();
                    if (tok) {
                        safeSend({
                            type: "app_check",
                            url: "",
                            method: "",
                            headers: {},
                            body: null,
                            token: String(tok),
                            ttl: null
                        });
                    }
                    return tok;
                };
            } catch (_) {}
            reportStatus("DefaultAppCheckTokenResult", true, "hooked", "hooked");
        } catch (e) {
            reportStatus(
                "DefaultAppCheckTokenResult",
                true,
                "skipped (obfuscated/absent)",
                "skipped"
            );
        }
    });
})();
