# Kalkan'ı derleme ve çalıştırma

[English](../BUILDING.md)

## Gereksinimler

* [rustup](https://rustup.rs). Derleyicinin tam sürümü (`x86_64-unknown-none`
  hedefi, `rustfmt` ve `clippy` ile birlikte stable 1.100.0) `rust-toolchain.toml`
  içinde sabitlenmiştir ve ilk kullanımda otomatik kurulur.
* UEFI ürün yazılımıyla (OVMF / edk2) birlikte QEMU (`qemu-system-x86_64`).
* git (sabitlenmiş Limine sürümünü indirmek için yalnızca bir kez kullanılır).

C derleyicisi, assembler, `make` ya da `xorriso` gerekmez.

### Windows

```powershell
winget install Rustlang.Rustup
winget install SoftwareFreedomConservancy.QEMU   # edk2 ürün yazılımı C:\Program Files\qemu\share içinde gelir
```

Visual Studio Build Tools yoksa kendi kendine yeten GNU araç zincirini kullan:

```powershell
rustup set default-host x86_64-pc-windows-gnu
```

### Linux (Debian/Ubuntu)

```sh
sudo apt install qemu-system-x86 ovmf git
```

### macOS

```sh
brew install qemu git
```

## Komutlar

| Komut | Ne yapar |
|---|---|
| `cargo xtask build` | Kullanıcı programlarını derler ve doğrular, onların özetlerini içeren normal bir çekirdek derler, Limine'i indirip doğrular ve `target/esp/` klasörünü hazırlar |
| `cargo xtask run` | `build` gibidir, ama bir *test çekirdeği* (`selftest` özelliği) derler ve seri konsolu terminaline bağlayarak QEMU'da açar. Testlerden sonra kabuk komut bekler; `exit` sistemi kapatır |
| `cargo xtask image` | USB bellekler için bir disk imajı (`target/dist/kalkan-v<version>-usb.img`): gerçek bir makinede önce test paketini, sonra kabuğu çalıştıran bir test çekirdeği |
| `cargo xtask check` | Statik denetimler: üçüncü taraf paket olmaması, `unsafe` kodun sınırlı kalması, yasak komutlar, CI sürümlerinin sabitlenmesi, belgelerin ABI (ikili arayüz) ile uyumu |
| `cargo xtask test` | Statik denetimler, ardından normal bir çekirdek ve bir test çekirdeği (`qemu-exit`, `audit`, `selftest` özellikleri) ile bütün QEMU senaryoları: üç makine boyutunda ve iki yerel APIC kipinde test paketi, normal çekirdek, rastgeleleştirme, koruması eksik işlemcide açılmama (fail-closed), açılışta kurcalama (~2,5 dk) |
| `cargo xtask test --quick` | Varsayılan makinede test paketi ve bir kurcalama testi (~1 dk) |
| `cargo xtask dist` | Sürüm sayfasındaki demo paketi: bir test çekirdeği ile Windows, Linux ve macOS için çalıştırma betikleri, `target/dist/` içinde |
| `cargo xtask run --window` | `run` gibidir, ama makinenin ekranını bir QEMU penceresinde gösterir: çekirdeğin ekran konsolu |
| `cargo xtask build --debug` / `run --debug` | Aynı işlemler, hata ayıklama (debug) çekirdeğiyle |
| `cargo test -p kalkan-core -p xtask` | Politika çekirdeğinin ve derleme aracının kendi bilgisayarında çalışan testleri |
| `cargo test -p kalkan-core --release -- --ignored` | Zorlama testleri (milyonlarca model adımı ve mutasyon) |
| `cargo +nightly fuzz run elf` (`fuzz/` içinde) | ELF doğrulayıcısını fuzz eder (`cargo install cargo-fuzz` gerekir) |

Her açılışın seri günlüğü `target/kalkan-*.log` dosyalarına yazılır. Testlerin nasıl
çalıştığı [TESTING.md](../TESTING.md) içinde anlatılır (İngilizce).

## Ortam değişkenleri

| Değişken | Amacı |
|---|---|
| `KALKAN_QEMU` | `qemu-system-x86_64` programının yolu |
| `KALKAN_OVMF` | OVMF/edk2 *kod* ürün yazılımı imajının yolu |
| `KALKAN_OVMF_VARS` | İsteğe bağlı değişken deposu şablonu |

## Açılış bölümü nasıl oluşturulur

```text
target/esp/
├── EFI/BOOT/BOOTX64.EFI          Limine (etiket v11.2.1-binary, commit + BLAKE2b sabitlenmiş)
└── boot/
    ├── kalkan                    çekirdek (PIE, yerini Limine belirler → KASLR)
    ├── init, sandbox             kullanıcı programları (PIE, yerini çekirdek belirler → ASLR)
    └── limine/limine.conf        her yol #<BLAKE2b-512> taşır
```

PIE, belleğin herhangi bir adresinden çalışabilen program biçimidir. ASLR
programların, KASLR ise çekirdeğin her açılışta rastgele bir adrese
yerleştirilmesidir.

QEMU bu klasörü bir FAT diski olarak gösterir (`-drive file=fat:rw:esp`). Gerçek
donanımda açmak için `target/esp/` içeriğini FAT32 biçimli bir USB belleğe kopyala ve
UEFI kipinde başlat. Çekirdek; NX (veri sayfalarında kod çalıştırmayı engeller), SMEP
ve SMAP (çekirdeğin kullanıcı belleğindeki kodu çalıştırmasını ve o belleğe erişmesini
engeller) korumaları olmayan işlemcilerde başlamayı reddeder.

## Gerçek donanım

Kalkan şimdiye kadar yalnızca QEMU'da denendi; gerçek makinelerden gelecek raporlar
çok değerlidir ("Real hardware report" issue formuna bak).

1. `cargo xtask image` komutunu çalıştır ya da sürüm sayfasından `.img` dosyasını indir.
2. İmajı bir USB belleğe yaz: Rufus veya balenaEtcher ile ya da
   `dd if=kalkan-v<version>-usb.img of=/dev/sdX bs=1M` komutuyla (bu işlem belleği
   siler; aygıt adını iki kez kontrol et).
3. Secure Boot'u kapat (önyükleyici imzalı değildir) ve USB belleği UEFI kipinde
   başlat.

İmajda bir test çekirdeği vardır: güvenlik test paketini makinende çalıştırır, sonra
kabuğu başlatır. Bunun yerine normal bir çekirdek istersen `cargo xtask build`
komutunu çalıştır ve `target/esp/` içeriğini FAT32 biçimli bir belleğe kopyala.

Günlük hem ekranda hem de ilk seri bağlantı noktasında görünür (COM1, 115200 baud,
8N1). İşlemcide Kalkan'ın şart koştuğu bir koruma (NX, SMEP, SMAP) yoksa çekirdek bunu
söyler ve durur.

## Sorun giderme

* **`linker 'x86_64-w64-mingw32-gcc' not found` / `link.exe not found`** — varsayılan
  araç zincirini yukarıda anlatıldığı gibi ayarla ya da Visual Studio Build Tools'u kur.
* **`PANIC: High memory allocator: Out of memory`** — bu iletiyi çekirdek değil,
  önyükleyici yazar: ürün yazılımı ve Limine için sanal makineye en az 128 MiB RAM
  gerekir.
* **`UEFI firmware (OVMF) not found`** — `ovmf` paketini kur ya da `KALKAN_OVMF`
  değişkenini ayarla.
* **`no reference digest ... compiled in`** — çekirdek `cargo xtask` kullanılmadan
  derlenmiş; doğrulanmamış modülleri çalıştırmayı tasarım gereği reddeder.
