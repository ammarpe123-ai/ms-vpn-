plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "ir.customer.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "ir.customer.vpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Ship one standalone APK that carries every ABI. ABI splits are disabled
    // because the split artifacts are not interchangeable: users who download a
    // single split (or the wrong one) cannot install it without the matching
    // companion, and the installer reports the package as invalid.
    splits {
        abi {
            isEnable = false
        }
    }

    packaging {
        jniLibs {
            // Compressed native libraries keep the universal APK a manageable
            // download; the installer extracts only the ABI that matches the device.
            useLegacyPackaging = true
        }
    }

    // Signing material is supplied only by the release operator through the
    // environment. No keystore or password is committed. When the variables are
    // absent the release variant is intentionally left unsigned.
    signingConfigs {
        val keystorePath = System.getenv("CUSTOMER_VPN_KEYSTORE")
        val keystorePassword = System.getenv("CUSTOMER_VPN_KEYSTORE_PASSWORD")
        val keyAliasValue = System.getenv("CUSTOMER_VPN_KEY_ALIAS")
        val keyPasswordValue = System.getenv("CUSTOMER_VPN_KEY_PASSWORD")
        if (listOf(keystorePath, keystorePassword, keyAliasValue, keyPasswordValue)
                .all { !it.isNullOrBlank() }
        ) {
            create("release") {
                storeFile = file(keystorePath!!)
                storePassword = keystorePassword
                keyAlias = keyAliasValue
                keyPassword = keyPasswordValue
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            signingConfig = signingConfigs.findByName("release")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-savedstate:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Pinned stable sing-box Android binding. Keep aligned with the upstream stable core.
    implementation("com.github.singbox-android:libbox:1.14.4")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    debugImplementation("androidx.compose.ui:ui-tooling")
}
