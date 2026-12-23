"""
SCANON's own catalogue of phone makers: the package namespaces each one uses,
and the apps through which each one installs software.

Written for SCANON from research (2026-12-23), not copied from any list. The
public debloat lists (UAD-NG GPL-3.0, universal-android-preinstalled-lists
LGPL-3.0, android-debloat-list AGPL-3.0) cannot ship in a closed product, and
sysapps.bayton.org states no licence: they were read as pointers only.

**The catalogue never trusts an app by itself.** Malware borrows these names
("com.samsung.security.update" is a classic). A namespace says which maker an
app *claims* to be from; what it is comes from evidence on the phone:

    * installed by the phone's firmware, the maker's updater or the maker's
      store -- each of which must itself be a system app on that phone
      (app_facts.apply_device_context);
    * the maker's signing key, shared by the phone's own system apps.

What the namespace decides is whether a claim is plausible: a maker's name on
*another* maker's phone, or one installed from an APK file, is impersonation
(behaviour.impersonation). On the maker's own phone, with no sign it was
installed from a file, it is not.

Brand keys are those of desktop.adb.connection_help.brand_of.
"""

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Optional, Tuple


@dataclass(frozen=True)
class Family:
    key: str
    name: str
    brands: FrozenSet[str]                 # connection_help.brand_of keys
    namespaces: Tuple[str, ...]            # package prefixes, ending in "."
    stores: Dict[str, str] = field(default_factory=dict)       # package -> label
    updaters: FrozenSet[str] = frozenset()       # update the maker's own apps
    preload_installers: FrozenSet[str] = frozenset()   # install maker/carrier picks


FAMILIES: Tuple[Family, ...] = (
    Family("samsung", "Samsung", frozenset({"samsung"}),
           ("com.samsung.", "com.sec."),
           stores={"com.sec.android.app.samsungapps": "Galaxy Store"},
           # "Configuration update" / "Samsung Recommended apps" installs the
           # carrier's and Samsung's chosen apps; the Application installer
           # installs preloads (Samsung Knox documentation lists both).
           preload_installers=frozenset({"com.samsung.android.app.omcagent",
                                         "com.sec.android.preloadinstaller"})),
    Family("xiaomi", "Xiaomi, Redmi, POCO", frozenset({"xiaomi"}),
           ("com.miui.", "com.xiaomi.", "com.mi.android.", "com.mi.global"),
           stores={"com.xiaomi.mipicks": "Xiaomi GetApps",
                   "com.xiaomi.market": "Xiaomi GetApps"},
           updaters=frozenset({"com.xiaomi.discover"})),
    Family("oppo", "OPPO, realme, OnePlus", frozenset({"oppo", "oneplus"}),
           ("com.oplus.", "com.coloros.", "com.heytap.", "com.nearme.",
            "com.oppo.", "com.realme.", "com.oneplus."),
           stores={"com.heytap.market": "OPPO App Market",
                   "com.oppo.market": "OPPO App Market",
                   "com.oneplus.market": "OnePlus Store"},
           # System app updaters: Game Center on an OPPO CPH2495 was
           # installed by com.oplus.sau (2026-12-23).
           updaters=frozenset({"com.oplus.sau", "com.coloros.sau"})),
    Family("vivo", "vivo, iQOO", frozenset({"vivo"}),
           ("com.vivo.", "com.bbk.", "com.iqoo."),
           stores={"com.bbk.appstore": "vivo App Store"},
           updaters=frozenset({"com.bbk.updater"})),
    Family("motorola", "Motorola", frozenset({"motorola"}), ("com.motorola.",)),
    Family("transsion", "Tecno, Infinix, itel", frozenset({"transsion"}),
           ("com.transsion.",)),
    Family("huawei", "Huawei", frozenset({"huawei"}), ("com.huawei.",),
           stores={"com.huawei.appmarket": "Huawei AppGallery"}),
    Family("honor", "Honor", frozenset({"honor"}), ("com.hihonor.",)),
    Family("nothing", "Nothing", frozenset({"nothing"}), ("com.nothing.",)),
    Family("sony", "Sony", frozenset({"sony"}), ("com.sonymobile.",)),
    Family("lg", "LG", frozenset({"lg"}), ("com.lge.",)),
)

#: Names that belong to Android itself or to Google: no phone's maker owns
#: them, so outside the firmware and a store they are always a pretence.
PLATFORM_NAMESPACES = ("android.", "com.android.", "com.google.android.")

#: App stores not tied to one maker.
OTHER_STORES = {"com.amazon.venezia": "Amazon Appstore"}

#: Preinstalled apps that install what a carrier or partner chose. Counted
#: only when the installer is itself a system app on the phone.
PARTNER_PRELOAD_INSTALLERS = frozenset({
    "com.facebook.system",                # Facebook App Installer
    "com.facebook.appmanager",            # Facebook App Manager
    "com.aura.oobe.samsung",              # Samsung AppCloud (ironSource Aura)
    "com.aura.oobe.samsung.gl",
    "com.ironsource.appcloud.oobe",
    "com.ironsource.appcloud.oobe.hutchison",
    "com.dti.samsung",                    # Digital Turbine Ignite (carriers)
    "com.dti.att",
    "com.dti.tracfone",
    "com.LogiaGroup.LogiaDeck",
})

KNOWN_STORES: Dict[str, str] = dict(OTHER_STORES)
for _f in FAMILIES:
    KNOWN_STORES.update(_f.stores)

#: Stores that ship inside a maker's firmware. An app claiming to be one but
#: not installed as a system app is not that store.
MAKER_STORES = frozenset(p for f in FAMILIES for p in f.stores)

OEM_UPDATERS = frozenset(p for f in FAMILIES for p in f.updaters)

PRELOAD_INSTALLERS = PARTNER_PRELOAD_INSTALLERS | frozenset(
    p for f in FAMILIES for p in f.preload_installers)

_BY_BRAND = {b: f for f in FAMILIES for b in f.brands}


def family_for_brand(brand: str) -> Optional[Family]:
    """The maker family of a phone, from connection_help.brand_of."""
    return _BY_BRAND.get(brand or "")


def family_for_package(package: str) -> Optional[Family]:
    """The maker whose namespace `package` uses, or None."""
    package = package or ""
    for f in FAMILIES:
        if package.startswith(f.namespaces):
            return f
    return None


def is_platform_name(package: str) -> bool:
    return (package or "").startswith(PLATFORM_NAMESPACES)
