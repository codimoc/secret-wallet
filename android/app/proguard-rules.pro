# Secret Wallet ProGuard / R8 rules
-keepattributes SourceFile,LineNumberTable
-keep class uk.prismoid.secretwallet.model.** { *; }

# Compile-time annotations referenced by Tink (via androidx.security:security-crypto)
-dontwarn com.google.errorprone.annotations.CanIgnoreReturnValue
-dontwarn com.google.errorprone.annotations.CheckReturnValue
-dontwarn com.google.errorprone.annotations.Immutable
-dontwarn com.google.errorprone.annotations.RestrictedApi
-dontwarn javax.annotation.Nullable
-dontwarn javax.annotation.concurrent.GuardedBy
