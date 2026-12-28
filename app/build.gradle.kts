plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.swopnil7.realroot"
    compileSdk = 37

    // One persistent release key so local and CI builds share a
    // signature (the debug config differs per machine/runner and
    // breaks in-app updates with a signature mismatch). Passwords
    // come from env in CI; local defaults match the committed
    // keystore for this sideload-only app.
    signingConfigs {
        create("release") {
            val envStore = providers.environmentVariable("KEYSTORE_PATH").orNull
            val envStorePass = providers.environmentVariable("KEYSTORE_PASSWORD").orNull
            val envAlias = providers.environmentVariable("KEY_ALIAS").orNull
            val envKeyPass = providers.environmentVariable("KEY_PASSWORD").orNull
            if (envStore != null && envStorePass != null && envAlias != null && envKeyPass != null) {
                storeFile = file(envStore)
                storePassword = envStorePass
                keyAlias = envAlias
                keyPassword = envKeyPass
            } else {
                storeFile = file("../keystore/realroot.keystore")
                storePassword = "realrootpass"
                keyAlias = "realroot"
                keyPassword = "realrootpass"
            }
        }
    }

    defaultConfig {
        applicationId = "com.swopnil7.realroot"
        minSdk = 29
        targetSdk = 35
        versionCode = 4
        versionName = "1.3"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        debug {
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "src/main/keepRules/rules.keep"
            )
        }
        release {
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "src/main/keepRules/rules.keep"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    buildFeatures {
        compose = true
        aidl = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/*.version"
            excludes += "/META-INF/licenses/*"
            excludes += "/META-INF/*.kotlin_module"
        }
        jniLibs {
            keepDebugSymbols += ""
        }
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material.icons.core)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.coroutines.core)

    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.80")
    implementation("dev.rikka.shizuku:provider:13.1.5")

    testImplementation(libs.androidx.core)
    testImplementation(libs.androidx.junit)
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.runner)
}

tasks.register<Copy>("copyReleaseApk") {
    from(layout.buildDirectory.dir("outputs/apk/release"))
    include("app-release.apk")
    into(rootProject.layout.projectDirectory.dir("release"))
    rename("app-release.apk", "RealRoot.apk")
}

afterEvaluate {
    tasks.findByName("assembleRelease")?.finalizedBy("copyReleaseApk")
}
