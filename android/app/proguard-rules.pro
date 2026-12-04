# libsignal e WebRTC usam JNI: não remover nem renomear classes chamadas do código nativo
-keep class org.signal.libsignal.** { *; }
-keep class org.webrtc.** { *; }
-dontwarn org.signal.libsignal.**
-dontwarn org.webrtc.**
-dontwarn okhttp3.internal.platform.**
