plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "pt.canalprivado"
    compileSdk = 36

    defaultConfig {
        applicationId = "pt.canalprivado"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    signingConfigs {
        create("release") {
            System.getenv("KEYSTORE_FILE")?.let {
                storeFile = file(it)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // Com chave própria (segredos no GitHub) as atualizações instalam por cima;
            // sem ela usa-se uma chave temporária e é preciso desinstalar antes de atualizar.
            signingConfig = if (System.getenv("KEYSTORE_FILE") != null) signingConfigs.getByName("release")
                            else signingConfigs.getByName("debug")
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        isCoreLibraryDesugaringEnabled = true // exigido pela libsignal
    }
    kotlin { jvmToolchain(17) }

    // Um APK por tipo de processador (muito mais pequeno). Quase todos os telemóveis atuais são arm64.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a")
            isUniversalApk = false
        }
    }

    buildFeatures { compose = true }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            // Biblioteca de testes da libsignal: não é usada em produção e ocupa ~160 MB
            excludes += "**/libsignal_jni_testing.so"
        }
        // Bibliotecas para macOS/Windows que vêm dentro da libsignal e não servem no Android
        resources { excludes += listOf("**/*.dylib", "**/*.dll", "**/*.jnilib") }
    }
    // NDK do ambiente de compilação: permite retirar os símbolos de depuração das bibliotecas nativas
    System.getenv("ANDROID_NDK_LATEST_HOME")?.let { home ->
        ndkPath = home
        file("$home/source.properties").readLines()
            .firstOrNull { it.startsWith("Pkg.Revision") }
            ?.substringAfter("=")?.trim()?.let { ndkVersion = it }
    }
}

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    // Encriptação: protocolo Signal oficial (X3DH/PQXDH + Double Ratchet)
    implementation("org.signal:libsignal-android:0.109.0")
    // Chamadas de voz e vídeo (DTLS-SRTP)
    implementation("io.getstream:stream-webrtc-android:1.3.9")
    // Rede
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    // Interface
    implementation(platform("androidx.compose:compose-bom:2025.08.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.2")
    implementation("androidx.core:core-ktx:1.16.0")
}
