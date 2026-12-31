plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.mouad.fdt"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.mouad.fdt.minimal"
        // 29 = Android 10: getConnectionOwnerUid() tells which app opened each connection.
        minSdk = 29
        targetSdk = 36
        versionCode = 2
        versionName = "2.0.0"
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    packaging { resources { excludes += "/META-INF/{AL2.0,LGPL2.1}" } }
}

dependencies {
    // Same versions that already build in Android Studio.
    implementation(platform("androidx.compose:compose-bom:2026.03.00"))
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    // Core icons (Home, Settings, Warning, Lock...). Pinned: the BOM no longer includes it.
    implementation("androidx.compose.material:material-icons-core:1.7.8")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")

    // Engine tests on the JVM (proxy, NAT, DNS, detector, MITM): ./gradlew test
    testImplementation("junit:junit:4.13.2")
}
