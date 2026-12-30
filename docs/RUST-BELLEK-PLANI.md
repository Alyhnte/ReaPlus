# Bellek katmanını Rust'a taşıma planı

Hedef: bellek okuma, tarama, yazma ve döküm ayrıştırma işleri `reaplus-mem.exe` adlı ayrı bir Rust
programında koşsun. MCP sunucusu, x64dbg/cdb/radare2 köprüleri, Frida kancaları ve diğer
analizler TypeScript'te kalır. İlk sürüm Windows içindir.

## Kurallar

- Aynı anda en çok **2 ajan**. Paralel yalnız dosya kümeleri ayrıksa; aksi halde tek ajan.
- Her ajan kendi git worktree'sinde ve kendi dalında çalışır: `rust-mem/<adim>`.
- Ajan yalnız kendi adımının "Dosyalar" listesine yazar. Ortak dosyaya (`main.rs`, `proto.rs`,
  `Cargo.toml`, `registerReaTools.ts`, sürüm dosyaları, CI) ihtiyaç duyarsa rapor eder.
- Ajan push, merge, yayın yapmaz. Ana oturum inceler, testleri koşar, birleştirir.
- Canlı testler yalnız testin kendi başlattığı hedef süreçte yapılır.
- Sahte başarı yok: yapılamayan iş `capability_unsupported` döner.

## Protokol (Adım 0'da sabitlenir)

`reaplus-mem <komut>`; istek stdin'den tek JSON, yanıt stdout'a tek JSON.
Başarı `{"ok":true,...}`, hata `{"ok":false,"code":"...","reason":"..."}`.
Adresler `"0x..."` metni, baytlar hex metni. Çıktı üst sınırı 1 MiB.

| Komut | İstek | Yanıt |
|---|---|---|
| `regions` | pid | taban, boyut, koruma, tür |
| `modules` | pid | ad, taban, boyut, yol |
| `read` | pid, adres, uzunluk (en çok 64 KiB) | hex |
| `scan` | pid, kalıp (`48 8B ?? 05`), koruma süzgeci, sınır | adresler |
| `write` | pid, adres, hex, `onay:true` | eski ve yeni baytlar |
| `pointers` | pid, hedef adres, derinlik, en büyük offset | zincirler |
| `dump-info` | dosya | modüller, iş parçacıkları, bölgeler |
| `dump-scan` | dosya, kalıp | adresler |

## Adımlar

| # | İş | Çalışma | Bağlı olduğu | Tahmin |
|---|---|---|---|---|
| 0 | İskelet ve protokol | tek | güçlendirme dalı `main`'de | 0,5-1 sa |
| 1A | Canlı okuma: regions, modules, read | **paralel** | 0 | 1-2 sa |
| 1B | Döküm: dump-info, dump-scan | **paralel** | 0 | 1,5-3 sa |
| 2A | scan ve pointers | **paralel** | 1A | 2-3 sa |
| 2B | TypeScript köprüsü | **paralel** | 0 (sahte yanıtla), son test 1A | 1-2 sa |
| 3 | write ve güvenlik kapısı | tek | 2A, 2B | 1-2 sa |
| 4 | Mevcut araçları bağlama | tek | 3 | 1-3 sa |
| 5 | CI, paketleme, belgeler, ölçüm | tek | 4 | 1-2 sa |

Toplam: 9-18 saat ajan çalışması; dalga 1 ve 2 paralel olduğu için kabaca 7-13 saat duvar saati.

### 0. İskelet (tek)
Dosyalar: `rust/reaplus-mem/{Cargo.toml,src/main.rs,src/proto.rs}`, boş `src/{live,dump,scan,write}.rs`.
`windows-sys` bağımlılığı, komut yönlendirme, JSON (`serde_json`), ortak hata türü.
Bitti sayılır: `cargo test` geçer, bilinmeyen komut düzgün hata döner.

### 1A. Canlı okuma
Dosyalar: `rust/reaplus-mem/src/live.rs`, `rust/reaplus-mem/tests/live.rs`.
`OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`, modül listesi. 32 ve 64 bit hedef.
Bitti sayılır: test kendi alt sürecini açar, bilinen bir imzayı adresinden okur.

### 1B. Döküm ayrıştırma
Dosyalar: `rust/reaplus-mem/src/dump.rs`, `rust/reaplus-mem/tests/dump.rs`.
Minidump (MDMP) akışları; dosya bellek eşlemesiyle okunur, toptan yüklenmez.
Bitti sayılır: cdb ile üretilen gerçek dökümde modül listesi cdb `lm` çıktısıyla eşleşir;
bozuk ve kesik dosya panik üretmez.

### 2A. Tarama
Dosyalar: `rust/reaplus-mem/src/scan.rs`, `rust/reaplus-mem/tests/scan.rs`.
Joker baytlı kalıp, bölge sınırına denk gelen eşleşme, paralel tarama, sonuç sınırı.
Bitti sayılır: yerleştirilen imzaların hepsi bulunur; 1 GiB hedefte süre kaydedilir.

### 2B. TypeScript köprüsü
Dosyalar: `src/rea-domains/memory/RustMemory.ts`, `tests/rust-memory.test.mjs`.
İkiliyi bulma (`REA_MEM_PATH`, paket dizini), süre ve çıktı sınırı, iptal, ikili yoksa dürüst hata.
Bitti sayılır: ikili olmadan ve sahte ikiliyle testler geçer.

### 3. Yazma ve güvenlik (tek, ana oturum gözden geçirir)
Dosyalar: `src/write.rs`, `tests/write.rs`, köprüde yazma yolu.
`onay:true` olmadan yazma yok; kendi süreci, sistem süreçleri ve korumalı süreçler reddedilir;
her yazma denetim kaydına girer.

### 4. Araçlara bağlama (tek)
Dosyalar: `registerReaTools.ts`, `toolMetadata.ts`, `toolsets.ts`, `conduit-core/dynamic_tools.ts`,
`rea-domains/nextgen/WindowsNativeNext.ts`.
`reaplus_mem_*` araçları eklenir; `reaplus_minidump_inspect` Rust yolunu kullanır. `memory_read` ve
`memory_write` açık bir debug oturumu varsa eski motorda kalır. Araç sayısı belgelerde güncellenir.

### 5. CI ve paketleme (tek)
Windows işinde `cargo test`; yayın akışında `reaplus-mem.exe` derleme; winget zip'ine ve npm
paketine ekleme (npm'e ikili koyma kararı kullanıcıya sorulur). Frida ile hız karşılaştırması.

## Riskler

- Antivirüs, başka sürecin belleğini okuyan/yazan imzasız exe'yi işaretleyebilir.
- Yönetici yetkisi isteyen hedefler okunamaz; hata açıkça bildirilir.
- Frida bağımlılığı bu planla kalkmaz: kanca ve izleme araçları onu kullanmaya devam eder.
