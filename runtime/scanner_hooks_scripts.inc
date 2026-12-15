/*
 * scanner_hooks rule action scripts.
 *
 * Imperative rule actions that read and/or mutate frame state, invoke managed framework code, build
 * framework objects, or compute a return value - anything beyond a constant force-return (which the
 * table and BuildValue handle directly). Kept next to the rule data and apart from the
 * general-purpose frame inspection/modification helpers in scanner_hooks.cc, which these call.
 *
 * Textually included by scanner_hooks.cc from inside its anonymous namespace, AFTER those frame
 * helpers are defined (e.g. GetReceiver / GetArgObject / GetStringFieldOf / SetStringField / GetArgSlot)
 * and BEFORE the instrumentation listener that dispatches to these functions. Not a standalone
 * translation unit; no include guards; do not #include it anywhere else.
 *
 * FAIL-SAFE INVARIANT: every managed invoke / object build here must degrade to "rule did not fire"
 * on any missing class / field / method, null arg, unexpected object shape, or pending exception -
 * never a crash. Each helper null-checks and clears pending exceptions; callbacks that cannot
 * complete return failure so the hooked method simply runs unmodified.
 */

// ---------------------------------------------------------------------------
// Framework class descriptors / member names used by the signature-spoof + SSL callbacks
// ---------------------------------------------------------------------------
constexpr const char* kArraysDescriptor = "Ljava/util/Arrays;";
constexpr const char* kAsListName = "asList";
constexpr const char* kAsListSig = "([Ljava/lang/Object;)Ljava/util/List;";
constexpr const char* kProceedName = "proceed";  // android.webkit.SslErrorHandler.proceed()V

constexpr const char* kSignatureDescriptor = "Landroid/content/pm/Signature;";
constexpr const char* kSignatureArrayDescriptor = "[Landroid/content/pm/Signature;";
constexpr const char* kSignatureBytesField = "mSignature";  // byte[]
constexpr const char* kByteArrayDescriptor = "[B";

constexpr const char* kSigningInfoDescriptor = "Landroid/content/pm/SigningInfo;";
constexpr const char* kSigningDetailsField = "mSigningDetails";
// android.content.pm.SigningDetails moved from PackageParser.SigningDetails (pre-T) to a top-level
// class in API 33 (T). Pick per g_sdk_int.
constexpr const char* kSigningDetailsDescriptorT = "Landroid/content/pm/SigningDetails;";
constexpr const char* kSigningDetailsDescriptorLegacy =
    "Landroid/content/pm/PackageParser$SigningDetails;";
constexpr const char* kSigningDetailsCtorSig = "([Landroid/content/pm/Signature;I)V";
constexpr int32_t kSignatureSchemeVersion = 3;  // SigningDetails signature-scheme-version argument

constexpr const char* kPackageInfoDescriptor = "Landroid/content/pm/PackageInfo;";
constexpr const char* kApplicationInfoDescriptor = "Landroid/content/pm/ApplicationInfo;";
constexpr const char* kPkgSignaturesField = "signatures";          // Signature[]
constexpr const char* kPkgSigningInfoField = "signingInfo";        // SigningInfo
constexpr const char* kPkgPackageNameField = "packageName";        // String
constexpr const char* kPkgApplicationInfoField = "applicationInfo";  // ApplicationInfo
constexpr const char* kPkgVersionCodeField = "versionCode";        // int
constexpr const char* kAppInfoFlagsField = "flags";                // int
constexpr const char* kAppInfoEnabledField = "enabled";            // boolean
constexpr const char* kCtorName = "<init>";

constexpr const char* kFakeGooglePackageName = "com.android.vending";
constexpr int32_t kFakeGoogleAppInfoFlags = 129;  // FLAG_SYSTEM | FLAG_UPDATED_SYSTEM_APP
// A fabricated Google PackageInfo must report a modern Play Services version: callers version-gate on
// it, and a 0 (default) sends some down legacy code paths that are broken on current Android -- e.g.
// firebase-iid takes a pre-12000000 registration branch that builds a PendingIntent without a
// mutability flag, which throws on targetSdk >= 31 (S+) and crashes the app's startup.
constexpr int32_t kFakeGoogleVersionCode = 240000000;

constexpr int32_t kFlagDebuggable = 0x2;  // ApplicationInfo.FLAG_DEBUGGABLE

// ---------------------------------------------------------------------------
// Managed-invoke + object-building primitives (fail-safe)
// ---------------------------------------------------------------------------

// Marshals a reference into the uint32_t arg slot layout ArtMethod::Invoke expects (same encoding as
// reflection.cc's ArgArray::Append).
uint32_t RefSlot(ObjPtr<mirror::Object> o) REQUIRES_SHARED(Locks::mutator_lock_) {
  return StackReference<mirror::Object>::FromMirrorPtr(o.Ptr()).AsVRegValue();
}

// Resolves a bootclasspath class by descriptor; clears any pending exception and returns null on
// failure (e.g. the class does not exist on this API level).
ObjPtr<mirror::Class> ResolveSystemClass(Thread* self, const char* descriptor)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  ObjPtr<mirror::Class> klass =
      Runtime::Current()->GetClassLinker()->FindSystemClass(self, descriptor);
  if (klass == nullptr) {
    self->ClearException();
  }
  return klass;
}

// Thin, fail-safe wrapper over ArtMethod::Invoke. Caller pre-marshals args (refs via RefSlot).
// Returns false (clearing any exception) on a null method or a thrown exception, so the caller can
// no-op. Must be called with t_in_hook already true (so the invoked managed code does not re-enter
// our listener).
bool InvokeManaged(Thread* self, ArtMethod* m, uint32_t* args, uint32_t args_size,
                   const char* shorty, JValue* result) REQUIRES_SHARED(Locks::mutator_lock_) {
  if (m == nullptr) {
    return false;
  }
  m->Invoke(self, args, args_size, result, shorty);
  if (self->IsExceptionPending()) {
    self->ClearException();
    return false;
  }
  return true;
}

// Builds a managed byte[] from raw bytes, or null on allocation failure.
ObjPtr<mirror::ByteArray> BuildByteArray(Thread* self, const uint8_t* data, size_t len)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  ObjPtr<mirror::ByteArray> arr = mirror::ByteArray::Alloc(self, static_cast<int32_t>(len));
  if (arr == nullptr) {
    self->ClearException();
    return nullptr;
  }
  if (len > 0) {
    memcpy(arr->GetData(), data, len);
  }
  return arr;
}

// Builds one android.content.pm.Signature from DER bytes. Allocates the object and sets its
// mSignature field directly (the Signature(byte[]) ctor does only that), avoiding a managed invoke.
// Returns null on any missing field / allocation failure. `sig_class` must be the Signature class.
ObjPtr<mirror::Object> BuildSignature(Thread* self, Handle<mirror::Class> sig_class,
                                      const uint8_t* der, size_t len)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<2> hs(self);
  Handle<mirror::ByteArray> bytes(hs.NewHandle(BuildByteArray(self, der, len)));
  if (bytes == nullptr) {
    return nullptr;
  }
  Handle<mirror::Object> sig(hs.NewHandle(sig_class->AllocObject(self)));
  if (sig == nullptr) {
    self->ClearException();
    return nullptr;
  }
  ArtField* f = sig_class->FindDeclaredInstanceField(kSignatureBytesField, kByteArrayDescriptor);
  if (f == nullptr) {
    return nullptr;
  }
  f->SetObject<false>(sig.Get(), bytes.Get());
  return sig.Get();
}

// Builds a Signature[] from a list of DER certs, or null on any failure.
ObjPtr<mirror::ObjectArray<mirror::Object>> BuildSignatureArray(
    Thread* self, const std::vector<std::vector<uint8_t>>& certs)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<3> hs(self);
  Handle<mirror::Class> sig_class(hs.NewHandle(ResolveSystemClass(self, kSignatureDescriptor)));
  if (sig_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::Class> arr_class(hs.NewHandle(ResolveSystemClass(self, kSignatureArrayDescriptor)));
  if (arr_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::ObjectArray<mirror::Object>> arr(hs.NewHandle(
      mirror::ObjectArray<mirror::Object>::Alloc(self, arr_class.Get(),
                                                 static_cast<int32_t>(certs.size()))));
  if (arr == nullptr) {
    self->ClearException();
    return nullptr;
  }
  for (size_t i = 0; i < certs.size(); ++i) {
    ObjPtr<mirror::Object> sig = BuildSignature(self, sig_class, certs[i].data(), certs[i].size());
    if (sig == nullptr) {
      return nullptr;
    }
    arr->Set(static_cast<int32_t>(i), sig);  // stored immediately; no alloc between build and Set
  }
  return arr.Get();
}

// Builds an android.content.pm.SigningInfo wrapping a SigningDetails built from `sigs`. Returns null
// on any missing class/field/ctor (so the caller keeps the plain-signatures spoof). `sigs` is a
// Signature[].
ObjPtr<mirror::Object> BuildSigningInfo(Thread* self,
                                        Handle<mirror::ObjectArray<mirror::Object>> sigs)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<4> hs(self);
  const char* details_desc =
      (g_sdk_int >= 33) ? kSigningDetailsDescriptorT : kSigningDetailsDescriptorLegacy;
  Handle<mirror::Class> details_class(hs.NewHandle(ResolveSystemClass(self, details_desc)));
  if (details_class == nullptr) {
    return nullptr;
  }
  ArtMethod* ctor =
      details_class->FindClassMethod(kCtorName, kSigningDetailsCtorSig, kRuntimePointerSize);
  if (ctor == nullptr) {
    return nullptr;
  }
  Handle<mirror::Object> details(hs.NewHandle(details_class->AllocObject(self)));
  if (details == nullptr) {
    self->ClearException();
    return nullptr;
  }
  // new SigningDetails(Signature[], int schemeVersion): args = [receiver, sigs, 3], shorty "VLI".
  uint32_t args[3] = {RefSlot(details.Get()), RefSlot(sigs.Get()),
                      static_cast<uint32_t>(kSignatureSchemeVersion)};
  JValue result;
  if (!InvokeManaged(self, ctor, args, sizeof(args), "VLI", &result)) {
    return nullptr;
  }
  Handle<mirror::Class> si_class(hs.NewHandle(ResolveSystemClass(self, kSigningInfoDescriptor)));
  if (si_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::Object> si(hs.NewHandle(si_class->AllocObject(self)));
  if (si == nullptr) {
    self->ClearException();
    return nullptr;
  }
  ArtField* f = si_class->FindDeclaredInstanceField(kSigningDetailsField, details_desc);
  if (f == nullptr) {
    return nullptr;
  }
  f->SetObject<false>(si.Get(), details.Get());
  return si.Get();
}

// Builds an android.content.pm.PackageInfo carrying `sigs` as its signatures (and, if
// with_signing_info, a SigningInfo). When package_name is non-null it is set. When google_app_info is
// true an ApplicationInfo (flags=129, enabled=true) is attached (fake Google package). Returns null
// on failure. `sigs` is a Signature[].
ObjPtr<mirror::Object> BuildPackageInfo(Thread* self, const char* package_name,
                                        Handle<mirror::ObjectArray<mirror::Object>> sigs,
                                        bool with_signing_info, bool google_app_info)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<4> hs(self);
  Handle<mirror::Class> pi_class(hs.NewHandle(ResolveSystemClass(self, kPackageInfoDescriptor)));
  if (pi_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::Object> pi(hs.NewHandle(pi_class->AllocObject(self)));
  if (pi == nullptr) {
    self->ClearException();
    return nullptr;
  }
  // signatures (always)
  ArtField* f_sigs =
      pi_class->FindDeclaredInstanceField(kPkgSignaturesField, kSignatureArrayDescriptor);
  if (f_sigs == nullptr) {
    return nullptr;  // without the signatures field this rule is pointless
  }
  f_sigs->SetObject<false>(pi.Get(), sigs.Get());
  // packageName (optional; allocate last-minute, store immediately)
  if (package_name != nullptr) {
    ObjPtr<mirror::String> name = mirror::String::AllocFromModifiedUtf8(self, package_name);
    if (name != nullptr) {
      SetStringField(pi.Get(), kPkgPackageNameField, name);
    } else {
      self->ClearException();
    }
  }
  // signingInfo (optional, best-effort: failure leaves just signatures set)
  if (with_signing_info) {
    ObjPtr<mirror::Object> si = BuildSigningInfo(self, sigs);
    if (si != nullptr) {
      ArtField* f_si =
          pi_class->FindDeclaredInstanceField(kPkgSigningInfoField, kSigningInfoDescriptor);
      if (f_si != nullptr) {
        f_si->SetObject<false>(pi.Get(), si);
      }
    }
  }
  // Populated for integrity/signature probes - PackageInfo: signatures, signingInfo, packageName,
  // versionCode; fake ApplicationInfo: packageName, flags, enabled. sourceDir/uid and the rest stay
  // default; fabricating them risks detectable inconsistencies.
  if (google_app_info) {
    // versionCode: a 0 default makes version-gated callers take legacy paths (see kFakeGoogleVersionCode)
    ArtField* f_vc = pi_class->FindDeclaredInstanceField(kPkgVersionCodeField, "I");
    if (f_vc != nullptr) {
      f_vc->SetInt<false>(pi.Get(), kFakeGoogleVersionCode);
    }
    Handle<mirror::Class> ai_class(hs.NewHandle(ResolveSystemClass(self, kApplicationInfoDescriptor)));
    if (ai_class != nullptr) {
      // held in a handle: the packageName String alloc below can move-GC and relocate it
      Handle<mirror::Object> ai(hs.NewHandle(ai_class->AllocObject(self)));
      if (ai != nullptr) {
        ArtField* f_flags = ai_class->FindDeclaredInstanceField(kAppInfoFlagsField, "I");
        if (f_flags != nullptr) {
          f_flags->SetInt<false>(ai.Get(), kFakeGoogleAppInfoFlags);
        }
        ArtField* f_enabled = ai_class->FindDeclaredInstanceField(kAppInfoEnabledField, "Z");
        if (f_enabled != nullptr) {
          f_enabled->SetBoolean<false>(ai.Get(), 1);
        }
        // packageName: same queried package as PackageInfo.packageName, so the two never disagree.
        // ApplicationInfo inherits packageName from PackageItemInfo rather than declaring it, so the
        // lookup must walk the hierarchy; a declared-only search would miss it and silently no-op.
        if (package_name != nullptr) {
          ArtField* f_pn = ai_class->FindInstanceField(kPkgPackageNameField, kStringDescriptor);
          if (f_pn != nullptr) {
            ObjPtr<mirror::String> ai_name = mirror::String::AllocFromModifiedUtf8(self, package_name);
            if (ai_name != nullptr) {
              f_pn->SetObject<false>(ai.Get(), ai_name);
            } else {
              self->ClearException();
            }
          }
        }
        ArtField* f_ai =
            pi_class->FindDeclaredInstanceField(kPkgApplicationInfoField, kApplicationInfoDescriptor);
        if (f_ai != nullptr) {
          f_ai->SetObject<false>(pi.Get(), ai.Get());
        }
      } else {
        self->ClearException();
      }
    }
  }
  return pi.Get();
}

// ---------------------------------------------------------------------------
// ProcessBuilder / JarFile helpers (command-list rewrite + verifier disable)
// ---------------------------------------------------------------------------
constexpr const char* kStringArrayDescriptor = "[Ljava/lang/String;";
constexpr const char* kListContainsName = "contains";
constexpr const char* kListContainsSig = "(Ljava/lang/Object;)Z";
constexpr const char* kListSizeName = "size";
constexpr const char* kListSizeSig = "()I";
constexpr const char* kListGetName = "get";
constexpr const char* kListGetSig = "(I)Ljava/lang/Object;";
constexpr const char* kProcessBuilderCommandField = "command";  // List<String>
constexpr const char* kJarFileVerifyField = "verify";           // boolean gate
constexpr const char* kJarFileVerifierField = "jv";             // JarVerifier reference
// The faked stdout of a bare `getprop` dump (one `key=value` per line).
constexpr const char* kFakeGetpropOutput =
    "ro.adb.secure=1\n"
    "ro.secure=1\n"
    "ro.boot.flash.locked=1\n"
    "ro.debuggable=0\n"
    "ro.boot.qemu=0\n"
    "ro.build.type=user\n"
    "ro.build.tags=release-keys\n"
    "ro.boot.verifiedbootstate=green\n"
    "ro.product.brand=google\n"
    "ro.product.manufacturer=google\n"
    "ro.product.device=pixel\n"
    "ro.product.model=pixel\n"
    "ro.product.name=exynos2100\n"
    "ro.hardware=exynos2100\n"
    "ro.build.fingerprint=" RASP_FINGERPRINT_LIT "\n"
    "sys.usb.state=mtp\n"
    "sys.usb.config=mtp\n";

// ProcessBuilder.start() command-spoof tokens: the shell probes RASP code runs (which / su /
// getprop) and the fake `su` name swapped in. The getprop property keys and their faked values are
// reused from scanner_hooks_rules.inc (kProp* arrays, kFake* constants) by the branch below.
constexpr const char* kCmdEcho = "echo";
constexpr const char* kCmdWhich = "which";
constexpr const char* kCmdWhichPath = "/system/bin/which";
constexpr const char* kCmdGetprop = "getprop";
constexpr const char* kCmdSu = "su";
constexpr const char* kCmdSuPath = "/system/xbin/su";
constexpr const char* kFakeSu = "fakesu";

// Finds an instance field by name (any type), searching the class and its superclasses, or null.
// Used where the field type is version-dependent (JarFile.jv) or simply unambiguous by name.
// Finds a non-static field by (name, declared type), searching the class and its superclasses.
// The type match matters: callers write via SetBoolean/SetObject, whose own type check is a DCHECK
// (compiled out in release), so a same-named field of the wrong type would otherwise cause an
// out-of-type raw write. A mismatch is treated as "not found" (fail-safe: the rule then no-ops).
ArtField* FindInstanceFieldByName(ObjPtr<mirror::Class> klass, const char* name,
                                  Primitive::Type expected)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  for (ObjPtr<mirror::Class> c = klass; c != nullptr; c = c->GetSuperClass()) {
    // ART keeps static and instance fields in one GetFields() array; skip statics.
    for (ArtField& f : c->GetFields()) {
      if (!f.IsStatic() && f.GetTypeAsPrimitiveType() == expected &&
          strcmp(f.GetName(), name) == 0) {
        return &f;
      }
    }
  }
  return nullptr;
}

// List.contains(s): invokes the receiver's contains(Object) with a fresh String. Fail-safe false.
bool ListContains(Thread* self, Handle<mirror::Object> list, const char* s)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  ArtMethod* contains =
      list->GetClass()->FindClassMethod(kListContainsName, kListContainsSig, kRuntimePointerSize);
  if (contains == nullptr) {
    return false;
  }
  StackHandleScope<1> hs(self);
  Handle<mirror::String> str(hs.NewHandle(mirror::String::AllocFromModifiedUtf8(self, s)));
  if (str == nullptr) {
    self->ClearException();
    return false;
  }
  uint32_t args[2] = {RefSlot(list.Get()), RefSlot(str.Get())};
  JValue r;
  if (!InvokeManaged(self, contains, args, sizeof(args), "ZL", &r)) {
    return false;
  }
  return r.GetZ() != 0;
}

// True if the list contains any key of a rules.inc kProp* array, so a getprop branch matches the
// same keys the SystemProperties.get rules use without a per-key ListContains chain. N is deduced.
template <size_t N>
bool ListContainsAnyOf(Thread* self, Handle<mirror::Object> list, const char* const (&keys)[N])
    REQUIRES_SHARED(Locks::mutator_lock_) {
  for (size_t i = 0; i < N; ++i) {
    if (ListContains(self, list, keys[i])) {
      return true;
    }
  }
  return false;
}

// True iff the list has exactly one element and it is the String `s` (size()==1 && get(0).equals(s)).
bool ListEqualsSingleton(Thread* self, Handle<mirror::Object> list, const char* s)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  ObjPtr<mirror::Class> cls = list->GetClass();
  ArtMethod* size_m = cls->FindClassMethod(kListSizeName, kListSizeSig, kRuntimePointerSize);
  ArtMethod* get_m = cls->FindClassMethod(kListGetName, kListGetSig, kRuntimePointerSize);
  if (size_m == nullptr || get_m == nullptr) {
    return false;
  }
  uint32_t sargs[1] = {RefSlot(list.Get())};
  JValue sres;
  if (!InvokeManaged(self, size_m, sargs, sizeof(sargs), "I", &sres) || sres.GetI() != 1) {
    return false;
  }
  uint32_t gargs[2] = {RefSlot(list.Get()), 0u};
  JValue gres;
  if (!InvokeManaged(self, get_m, gargs, sizeof(gargs), "LI", &gres)) {
    return false;
  }
  ObjPtr<mirror::Object> e0 = gres.GetL();
  return e0 != nullptr && e0->IsString() && e0->AsString()->Equals(s);
}

// Builds a java.util.List<String> of the given literals via Arrays.asList(new String[]{...}), or null.
ObjPtr<mirror::Object> MakeStringList(Thread* self, const std::vector<const char*>& items)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<3> hs(self);
  Handle<mirror::Class> arrays(hs.NewHandle(ResolveSystemClass(self, kArraysDescriptor)));
  if (arrays == nullptr) {
    return nullptr;
  }
  Handle<mirror::Class> str_arr(hs.NewHandle(ResolveSystemClass(self, kStringArrayDescriptor)));
  if (str_arr == nullptr) {
    return nullptr;
  }
  Handle<mirror::ObjectArray<mirror::Object>> arr(hs.NewHandle(
      mirror::ObjectArray<mirror::Object>::Alloc(self, str_arr.Get(),
                                                 static_cast<int32_t>(items.size()))));
  if (arr == nullptr) {
    self->ClearException();
    return nullptr;
  }
  for (size_t i = 0; i < items.size(); ++i) {
    ObjPtr<mirror::String> s = mirror::String::AllocFromModifiedUtf8(self, items[i]);
    if (s == nullptr) {
      self->ClearException();
      return nullptr;
    }
    arr->Set(static_cast<int32_t>(i), s);  // stored immediately; no alloc between build and Set
  }
  ArtMethod* as_list = arrays->FindClassMethod(kAsListName, kAsListSig, kRuntimePointerSize);
  uint32_t args[1] = {RefSlot(arr.Get())};
  JValue result;
  if (!InvokeManaged(self, as_list, args, sizeof(args), "LL", &result)) {
    return nullptr;
  }
  return result.GetL();
}

// ---------------------------------------------------------------------------
// Settings-content-query cursor spoof (kCbSpoofSettingsCursor) helpers
// ---------------------------------------------------------------------------
constexpr const char* kMatrixCursorDescriptor = "Landroid/database/MatrixCursor;";
constexpr const char* kMatrixCursorCtorSig = "([Ljava/lang/String;)V";
constexpr const char* kMatrixCursorAddRowName = "addRow";
constexpr const char* kMatrixCursorAddRowSig = "([Ljava/lang/Object;)V";
constexpr const char* kObjectArrayDescriptor = "[Ljava/lang/Object;";
constexpr const char* kUriToStringName = "toString";
constexpr const char* kUriToStringSig = "()Ljava/lang/String;";
// Settings-provider column names. The fabricated cursor mirrors the query's projection, filling
// "value" with the spoofed value, "name" with the setting key, "_id" with "0", and any other
// projected column with the value. This makes both positional reads (an app that projects
// ["value"] and reads getString(0)) and named reads (getColumnIndex("value")) correct.
constexpr const char* kSettingsColumnId = "_id";
constexpr const char* kSettingsColumnName = "name";
constexpr const char* kSettingsColumnValue = "value";

// Allocates the array class named by `array_descriptor` ("[Ljava/lang/String;" or
// "[Ljava/lang/Object;") holding `items` as freshly allocated Strings. Null on any allocation
// failure. Each String is stored immediately after it is built, so no alloc falls between build and
// Set (the array handle keeps it alive).
ObjPtr<mirror::ObjectArray<mirror::Object>> BuildStringCells(Thread* self,
                                                            const char* array_descriptor,
                                                            const std::vector<std::string>& items)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  StackHandleScope<2> hs(self);
  Handle<mirror::Class> arr_class(hs.NewHandle(ResolveSystemClass(self, array_descriptor)));
  if (arr_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::ObjectArray<mirror::Object>> arr(hs.NewHandle(
      mirror::ObjectArray<mirror::Object>::Alloc(self, arr_class.Get(),
                                                 static_cast<int32_t>(items.size()))));
  if (arr == nullptr) {
    self->ClearException();
    return nullptr;
  }
  for (size_t i = 0; i < items.size(); ++i) {
    ObjPtr<mirror::String> s = mirror::String::AllocFromModifiedUtf8(self, items[i].c_str());
    if (s == nullptr) {
      self->ClearException();
      return nullptr;
    }
    arr->Set(static_cast<int32_t>(i), s);
  }
  return arr.Get();
}

// Builds a MatrixCursor whose columns are exactly `columns` (the query's projection, or {_id, name,
// value} when the app passed none) and that has one row: "value" -> the spoofed value, "name" -> the
// setting key, "_id" -> "0", any other projected column -> the value. Mirroring the projection makes
// both positional reads (projection ["value"] then getString(0)) and named reads correct. _id is
// carried as the string "0" (MatrixCursor.getLong/getInt parse it, getString returns it), so no
// boxing is needed. Returns null on any missing class/ctor/method or allocation failure, so the
// caller no-ops and the real query runs.
ObjPtr<mirror::Object> BuildSettingsCursor(Thread* self, const std::vector<std::string>& columns,
                                           const char* name, const char* value)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  std::vector<std::string> cells;
  cells.reserve(columns.size());
  for (const std::string& col : columns) {
    if (col == kSettingsColumnName) {
      cells.emplace_back(name);
    } else if (col == kSettingsColumnId) {
      cells.emplace_back("0");
    } else {
      cells.emplace_back(value);  // "value", or any other projected column: report the spoofed value
    }
  }
  StackHandleScope<4> hs(self);
  Handle<mirror::Class> mc_class(hs.NewHandle(ResolveSystemClass(self, kMatrixCursorDescriptor)));
  if (mc_class == nullptr) {
    return nullptr;
  }
  Handle<mirror::ObjectArray<mirror::Object>> cols(hs.NewHandle(
      BuildStringCells(self, kStringArrayDescriptor, columns)));
  if (cols == nullptr) {
    return nullptr;
  }
  ArtMethod* ctor = mc_class->FindClassMethod(kCtorName, kMatrixCursorCtorSig, kRuntimePointerSize);
  if (ctor == nullptr) {
    return nullptr;
  }
  Handle<mirror::Object> cursor(hs.NewHandle(mc_class->AllocObject(self)));
  if (cursor == nullptr) {
    self->ClearException();
    return nullptr;
  }
  // args = [receiver, cols], shorty "VL"
  uint32_t cargs[2] = {RefSlot(cursor.Get()), RefSlot(cols.Get())};
  JValue cres;
  if (!InvokeManaged(self, ctor, cargs, sizeof(cargs), "VL", &cres)) {
    return nullptr;
  }
  Handle<mirror::ObjectArray<mirror::Object>> row(hs.NewHandle(
      BuildStringCells(self, kObjectArrayDescriptor, cells)));
  if (row == nullptr) {
    return nullptr;
  }
  ArtMethod* add_row = mc_class->FindClassMethod(kMatrixCursorAddRowName, kMatrixCursorAddRowSig,
                                                 kRuntimePointerSize);
  if (add_row == nullptr) {
    return nullptr;
  }
  // args = [receiver, row], shorty "VL"
  uint32_t rargs[2] = {RefSlot(cursor.Get()), RefSlot(row.Get())};
  JValue rres;
  if (!InvokeManaged(self, add_row, rargs, sizeof(rargs), "VL", &rres)) {
    return nullptr;
  }
  return cursor.Get();
}

// ---------------------------------------------------------------------------
// kCallbackReturn: compute a return value (may invoke managed code)
// ---------------------------------------------------------------------------

// Result of a compute-and-return callback. ref is a JNI global ref to the object result (released by
// the listener after delivery); is_void marks a void force-return; ok=false means "do not
// force-return" (method runs unmodified).
struct CallbackReturnResult {
  bool ok = false;
  bool is_void = false;
  jobject ref = nullptr;
};

CallbackReturnResult MakeObjectResult(Thread* self, ObjPtr<mirror::Object> obj)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  CallbackReturnResult r;
  r.ok = true;
  r.is_void = false;
  r.ref = (obj == nullptr) ? nullptr : Runtime::Current()->GetJavaVM()->AddGlobalRef(self, obj);
  return r;
}

CallbackReturnResult RunCallbackReturn(Thread* self, const Rule* rule, ShadowFrame* sf,
                                       ArtMethod* method) REQUIRES_SHARED(Locks::mutator_lock_) {
  CallbackReturnResult fail;  // ok == false
  switch (rule->int_value) {
    case kCbCheckServerTrustedList: {
      // X509TrustManager.checkServerTrusted(X509Certificate[] chain, ...): return Arrays.asList(chain).
      mirror::Object* chain = GetArgObject(sf, method, 0);
      if (chain == nullptr) {
        return fail;
      }
      StackHandleScope<2> hs(self);
      Handle<mirror::Object> chain_h(hs.NewHandle(chain));
      Handle<mirror::Class> arrays(hs.NewHandle(ResolveSystemClass(self, kArraysDescriptor)));
      if (arrays == nullptr) {
        return fail;
      }
      ArtMethod* as_list = arrays->FindClassMethod(kAsListName, kAsListSig, kRuntimePointerSize);
      uint32_t args[1] = {RefSlot(chain_h.Get())};
      JValue result;
      if (!InvokeManaged(self, as_list, args, sizeof(args), "LL", &result)) {
        return fail;
      }
      return MakeObjectResult(self, result.GetL());
    }
    case kCbWebViewProceed: {
      // WebViewClient.onReceivedSslError(WebView, SslErrorHandler handler, SslError): handler.proceed().
      mirror::Object* handler = GetArgObject(sf, method, 1);
      if (handler == nullptr) {
        return fail;
      }
      StackHandleScope<1> hs(self);
      Handle<mirror::Object> handler_h(hs.NewHandle(handler));
      ArtMethod* proceed =
          handler_h->GetClass()->FindClassMethod(kProceedName, kVoidNoArgsSignature,
                                                  kRuntimePointerSize);
      uint32_t args[1] = {RefSlot(handler_h.Get())};
      JValue result;
      if (!InvokeManaged(self, proceed, args, sizeof(args), "V", &result)) {
        return fail;
      }
      CallbackReturnResult r;
      r.ok = true;
      r.is_void = true;  // onReceivedSslError returns void
      return r;
    }
    case kCbFakeGooglePackageInfo: {
      // getPackageInfo("com.android.vending"/gms, ...): return a fabricated Google PackageInfo built
      // off the embedded Google platform signing cert.
      // packageName must echo the queried package (arg0, already matched to kGooglePackages) so a gms
      // query does not come back naming vending. Read it into a native string before any managed
      // allocation (ToModifiedUtf8 copies, so no ObjPtr is held across a GC safepoint).
      ObjPtr<mirror::String> requested = GetStringArg(sf, method, 0);
      std::string requested_pkg = (requested != nullptr) ? requested->ToModifiedUtf8()
                                                         : std::string(kFakeGooglePackageName);
      std::vector<std::vector<uint8_t>> certs;
      certs.emplace_back(kGoogleCertDer, kGoogleCertDer + kGoogleCertDerLen);
      StackHandleScope<1> hs(self);
      Handle<mirror::ObjectArray<mirror::Object>> sigs(hs.NewHandle(BuildSignatureArray(self, certs)));
      if (sigs == nullptr) {
        return fail;
      }
      ObjPtr<mirror::Object> pkg = BuildPackageInfo(self, requested_pkg.c_str(), sigs,
                                                    /*with_signing_info=*/true,
                                                    /*google_app_info=*/true);
      if (pkg == nullptr) {
        return fail;
      }
      return MakeObjectResult(self, pkg);
    }
    case kCbJarFileSkipVerifier: {
      // java.util.jar.JarFile.maybeInstantiateVerifier(): disable JAR/APK signature verification by
      // clearing the verify gate (and the verifier reference, if present) on the receiver, then skip
      // the method body (force-return void). If the verify field is absent we fail-safe: the method
      // runs unmodified. jv's type is version-dependent, so it is matched by name.
      mirror::Object* jf = GetReceiver(sf, method);
      if (jf == nullptr) {
        return fail;
      }
      ObjPtr<mirror::Class> cls = jf->GetClass();
      ArtField* f_verify = FindInstanceFieldByName(cls, kJarFileVerifyField, Primitive::kPrimBoolean);
      if (f_verify == nullptr) {
        return fail;
      }
      f_verify->SetBoolean<false>(jf, 0);
      ArtField* f_jv = FindInstanceFieldByName(cls, kJarFileVerifierField, Primitive::kPrimNot);
      if (f_jv != nullptr) {
        f_jv->SetObject<false>(jf, nullptr);
      }
      CallbackReturnResult r;
      r.ok = true;
      r.is_void = true;  // maybeInstantiateVerifier returns void
      return r;
    }
    case kCbSpoofSettingsCursor: {
      // Settings Uri for an ADB / developer-options key -> fabricated cursor reporting 0 (off).
      // Any other Uri -> fail (the real query runs unmodified).
      mirror::Object* uri = GetArgObject(sf, method, 0);
      if (uri == nullptr) {
        return fail;
      }
      StackHandleScope<1> hs(self);
      Handle<mirror::Object> uri_h(hs.NewHandle(uri));
      ArtMethod* to_string =
          uri_h->GetClass()->FindClassMethod(kUriToStringName, kUriToStringSig, kRuntimePointerSize);
      if (to_string == nullptr) {
        return fail;
      }
      uint32_t args[1] = {RefSlot(uri_h.Get())};
      JValue res;
      if (!InvokeManaged(self, to_string, args, sizeof(args), "L", &res)) {
        return fail;
      }
      ObjPtr<mirror::Object> uri_str_obj = res.GetL();
      if (uri_str_obj == nullptr || !uri_str_obj->IsString()) {
        return fail;
      }
      std::string uri_str = uri_str_obj->AsString()->ToModifiedUtf8();
      if (uri_str.rfind(kSettingsContentPrefix, 0) != 0) {
        return fail;
      }
      const char* matched_key = nullptr;
      for (const char* suffix : kSettingsAdbDevUriSuffixes) {
        const size_t slen = std::strlen(suffix);
        if (uri_str.size() >= slen && uri_str.compare(uri_str.size() - slen, slen, suffix) == 0) {
          matched_key = suffix + 1;  // drop the leading '/': the bare setting name
          break;
        }
      }
      if (matched_key == nullptr) {
        return fail;  // a settings uri, but not one of the ADB / dev-options keys
      }
      // Mirror the query's projection (arg 1, a String[]) so the fabricated cursor's columns match
      // what the caller reads. Read the names into a native vector before any allocation (no GC
      // safepoint between). An absent/empty projection falls back to the provider's default columns.
      std::vector<std::string> columns;
      mirror::Object* proj = GetArgObject(sf, method, 1);
      if (proj != nullptr && proj->GetClass()->IsObjectArrayClass()) {
        ObjPtr<mirror::ObjectArray<mirror::Object>> parr = proj->AsObjectArray<mirror::Object>();
        const int32_t plen = parr->GetLength();
        for (int32_t i = 0; i < plen; ++i) {
          ObjPtr<mirror::Object> e = parr->Get(i);
          if (e != nullptr && e->IsString()) {
            columns.push_back(e->AsString()->ToModifiedUtf8());
          }
        }
      }
      if (columns.empty()) {
        columns = {kSettingsColumnId, kSettingsColumnName, kSettingsColumnValue};
      }
      ObjPtr<mirror::Object> cursor = BuildSettingsCursor(self, columns, matched_key, kFakeSettingOff);
      if (cursor == nullptr) {
        return fail;
      }
      return MakeObjectResult(self, cursor);
    }
    default:
      return fail;
  }
}

// ---------------------------------------------------------------------------
// kCallbackMutateReturn: mutate the returned object on MethodExited
// ---------------------------------------------------------------------------

void RunMutateReturnCallback(Thread* self, const Rule* rule, ObjPtr<mirror::Object> ret)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  if (ret == nullptr) {
    return;
  }
  switch (rule->int_value) {
    case kCbClearApplicationInfoDebuggable: {
      // ApplicationInfo returned by getApplicationInfo: clear FLAG_DEBUGGABLE so a later read of
      // appInfo.flags no longer reports the app as debuggable (field reads can't be intercepted, so
      // we clear the bit on the object itself).
      ObjPtr<mirror::Class> ai_class = ret->GetClass();
      ArtField* f = ai_class->FindDeclaredInstanceField(kAppInfoFlagsField, "I");
      if (f != nullptr) {
        f->SetInt<false>(ret, f->GetInt(ret) & ~kFlagDebuggable);
      }
      break;
    }
    default:
      break;
  }
}

// ---------------------------------------------------------------------------
// kCallbackMutate: mutate arg/this/caller state, then let the method run
// ---------------------------------------------------------------------------

// Forces the void-returning caller of SSLPeerUnverifiedException.<init> to return instead of
// throwing. This covers certificate-pinning checks that construct and throw the exception directly
// (a void-returning check method) rather than failing through one of the hooked verifier methods.
// We are synchronously inside the ctor's entry hook on our own thread; the caller is parked at the
// invoke, a safe point. When the caller already runs interpreted we set force-pop on its shadow
// frame directly - the interpreter honors it before the caller's next instruction (the `throw`), so
// the caller returns void instead. A COMPILED caller cannot be handled here: materializing its
// interpreter frame requires deoptimizing the stack, and Instrumentation::InstrumentThreadStack
// needs the mutator lock held exclusively, which an entry hook (held shared / Runnable) cannot take.
// That case is left unmodified (fail-safe); pinning checks typically run interpreted early on and
// under instrumentation, which is when this fires.
void ForceStepOutVoidCaller(Thread* self) REQUIRES_SHARED(Locks::mutator_lock_) {
  struct CallerVisitor final : public StackVisitor {
    explicit CallerVisitor(Thread* t)
        : StackVisitor(t, nullptr, StackWalkKind::kIncludeInlinedFrames) {}
    bool VisitFrame() override REQUIRES_SHARED(Locks::mutator_lock_) {
      ArtMethod* m = GetMethod();
      // Runtime/callee-save frames carry a non-null ArtMethod with no declaring class, so reading
      // their shorty below would deref a null mirror::Class at offset 0x10. Skip them, along with
      // nullptr transition frames, to reach the real managed caller.
      if (m == nullptr || m->IsRuntimeMethod()) {
        return true;
      }
      if (depth_ == 0) {
        depth_ = 1;  // frame 0 is the ctor itself
        return true;
      }
      caller = m;
      // GetShorty is unsafe on a proxy method (no dex-backed shorty); treat such a caller as non-void
      const char* shorty = m->IsProxyMethod() ? nullptr : m->GetShorty();
      caller_returns_void = (shorty != nullptr && shorty[0] == 'V');
      caller_sf = GetCurrentShadowFrame();  // non-null only for an interpreted caller
      return false;  // stop at the caller
    }
    int depth_ = 0;
    ArtMethod* caller = nullptr;
    bool caller_returns_void = false;
    ShadowFrame* caller_sf = nullptr;
  };

  CallerVisitor v(self);
  v.WalkStack();
  if (v.caller != nullptr && v.caller_returns_void && v.caller_sf != nullptr) {
    v.caller_sf->SetForcePopFrame(true);
  }
}

// Runs a kCallbackMutate rule. Mutates arg/this/caller state in place; the method then runs normally.
void RunMutateCallback(Thread* self, const Rule* rule, ShadowFrame* sf, ArtMethod* method)
    REQUIRES_SHARED(Locks::mutator_lock_) {
  switch (rule->int_value) {
    case kCbBindServiceSpoof: {
      // bindService(Intent, ServiceConnection, int): when the Intent's action is a Play Integrity /
      // SafetyNet bind, repoint it from the real GMS/Play package to the decoy helper app
      // (kBindServiceSpoofPackage), which answers with stub/benign results.
      mirror::Object* intent_raw = GetArgObject(sf, method, 0);
      if (intent_raw == nullptr) {
        return;
      }
      // hold the Intent in a handle because the allocation below can move-GC and relocate it before the write
      StackHandleScope<1> hs(self);
      Handle<mirror::Object> intent(hs.NewHandle(intent_raw));
      ObjPtr<mirror::String> action = GetStringFieldOf(intent.Get(), kIntentActionField);
      if (action == nullptr) {
        return;
      }
      bool matched = false;
      for (const char* a : kIntegrityBindActions) {
        if (action->Equals(a)) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        return;
      }
      ObjPtr<mirror::String> fake =
          mirror::String::AllocFromModifiedUtf8(self, kBindServiceSpoofPackage);
      if (fake != nullptr) {
        SetStringField(intent.Get(), kIntentPackageField, fake);
      }
      break;
    }
    case kCbClearSecureFlag: {
      // Window.addFlags(int) / setFlags(int flags, int mask): clear FLAG_SECURE from the int args in
      // place so the secure flag can never be applied. addFlags has one int (arg 0); setFlags has two
      // (args 0 and 1). GetArgSlot returns -1 for an absent arg, so the second clear is a no-op for
      // addFlags.
      static constexpr int32_t kFlagSecure = 0x2000;  // WindowManager.LayoutParams.FLAG_SECURE
      int slot0 = GetArgSlot(method, 0);
      if (slot0 >= 0) {
        sf->SetVReg(static_cast<size_t>(slot0), sf->GetVReg(static_cast<size_t>(slot0)) & ~kFlagSecure);
      }
      int slot1 = GetArgSlot(method, 1);
      if (slot1 >= 0) {
        sf->SetVReg(static_cast<size_t>(slot1), sf->GetVReg(static_cast<size_t>(slot1)) & ~kFlagSecure);
      }
      break;
    }
    case kCbSslPeerUnverifiedStepOut: {
      // SSLPeerUnverifiedException.<init>: if the caller is a void-returning method (a pinning-style
      // check that throws this exception directly), force it to return instead of throwing.
      ForceStepOutVoidCaller(self);
      break;
    }
    case kCbProcessBuilderSpoofCommand: {
      // java.lang.ProcessBuilder.start(): shell-based RASP probes exec commands like `which su`,
      // `getprop <key>`, or `su`. Inspect the receiver's command list and, when it matches a probe,
      // replace it with one that yields benign faked output; then let start() run. Fail-safe: any
      // missing field / failed invoke leaves the command untouched and the process runs as-is.
      mirror::Object* pb = GetReceiver(sf, method);
      if (pb == nullptr) {
        return;
      }
      ArtField* f_cmd = FindInstanceFieldByName(pb->GetClass(), kProcessBuilderCommandField, Primitive::kPrimNot);
      if (f_cmd == nullptr) {
        return;
      }
      StackHandleScope<2> hs(self);
      Handle<mirror::Object> pb_h(hs.NewHandle(pb));
      Handle<mirror::Object> cmd(hs.NewHandle(f_cmd->GetObject(pb)));
      if (cmd == nullptr) {
        return;
      }
      ObjPtr<mirror::Object> repl;
      const bool is_which =
          ListContains(self, cmd, kCmdWhich) || ListContains(self, cmd, kCmdWhichPath);
      if (is_which) {
        if (ListContains(self, cmd, kCmdSu)) {
          repl = MakeStringList(self, {kCmdWhich, kFakeSu});
        }
      } else if (ListContainsAnyOf(self, cmd, kPropSecureBoot)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeSecureValue});
      } else if (ListContainsAnyOf(self, cmd, kPropDebuggableQemu)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeDebuggableValue});
      } else if (ListContainsAnyOf(self, cmd, kPropBuildType)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeBuildType});
      } else if (ListContainsAnyOf(self, cmd, kPropBuildTags)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeBuildTags});
      } else if (ListContainsAnyOf(self, cmd, kPropBootState)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeVerifiedBootState});
      } else if (ListContainsAnyOf(self, cmd, kPropBrand)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeBrand});
      } else if (ListContainsAnyOf(self, cmd, kPropDevice)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeModel});
      } else if (ListContainsAnyOf(self, cmd, kPropHardware)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeHardware});
      } else if (ListContainsAnyOf(self, cmd, kPropBuildFingerprint)) {
        repl = MakeStringList(self, {kCmdEcho, kFingerprint});
      } else if (ListContainsAnyOf(self, cmd, kPropAdbTcpPort)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeAdbTcpPort});
      } else if (ListContainsAnyOf(self, cmd, kPropUsbState)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeUsbState});
      } else if (ListContains(self, cmd, kCmdSu) || ListContains(self, cmd, kCmdSuPath)) {
        repl = MakeStringList(self, {kFakeSu});
      } else if (ListEqualsSingleton(self, cmd, kCmdGetprop)) {
        repl = MakeStringList(self, {kCmdEcho, kFakeGetpropOutput});
      }
      if (repl != nullptr) {
        f_cmd->SetObject<false>(pb_h.Get(), repl);
      }
      break;
    }
    default:
      break;
  }
}
