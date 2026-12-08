<div align="center">

<img src="resources/home.png" alt="CCNA Companion" width="800"/>

# CCNA Companion

**رفيقك في رحلة تعلّم CCNA 200-301**
*Your study partner for the Cisco CCNA 200-301 exam*

![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4)
![GUI](https://img.shields.io/badge/GUI-Win32-lightgrey)
![Size](https://img.shields.io/badge/exe-~1.4%20MB-green)

</div>

---

## نبذة عن البرنامج

**CCNA Companion** برنامج لويندوز مكتوب بلغة **C++17** وواجهته رسومية مبنية على **Win32 API**، وما يحتاج أي مكتبات خارجية. يجمع لطالب CCNA في مكان واحد:

- أدوات حساب الشبكات: السبنتة و VLSM وتلخيص المسارات و IPv6
- مرجع كامل لأوامر **Cisco Packet Tracer**
- شرح البروتوكولات مع أمثلة
- لابات تطبيقية وأدلة لحل المشاكل
- تمارين واختبارات وبطاقات مراجعة
- خطة مذاكرة مبنية على مواضيع الاختبار الرسمية، مع متابعة لتقدمك

> ملف `exe` واحد يشتغل مباشرة بدون تثبيت، وتقدمك ينحفظ تلقائياً.

## About (English)

CCNA Companion is a single-file **C++17 / Win32** desktop application that bundles subnetting tools, a Packet Tracer command reference, protocol explanations, guided labs, practice quizzes, flashcards and a study-plan tracker for the **Cisco CCNA 200-301** exam.

---

## المميزات

### 🧮 الأدوات
| الأداة | الوصف |
|---|---|
| **Subnet Calculator** | يدخل الـ IP بالبريفكس أو الماسك، ويطلع الشبكة والبرودكاست ومدى الأجهزة وعددها والـ Wildcard والتمثيل الثنائي. ويقسّم الشبكة حسب عدد الشبكات أو عدد الأجهزة أو البريفكس الجديد |
| **VLSM Calculator** | يوزّع الشبكات من الأكبر للأصغر، ويحسب المساحة المتبقية، ويولّد كونفيق للراوتر (Subinterfaces و DHCP و OSPF) |
| **Route Summarization** | يلخّص مجموعة شبكات في مسار واحد، وينبّهك إذا التلخيص غطّى عناوين زيادة عن اللي أدخلتها |
| **Converters & IPv6** | تحويل بين الثنائي والعشري والست عشري، وتوسيع واختصار عناوين IPv6، وحساب EUI-64، والتحويل بين Mask و Wildcard، وتحويل مدى عناوين إلى CIDR |
| **Config Builder** | تدخل الـ VLANs والخيارات، ويطلع لك كونفيق كامل للراوتر والسويتش: VLAN و Trunk و Router-on-a-Stick و DHCP و NAT/PAT و SSH و OSPF/EIGRP/RIP و Port Security |

### 📚 التعلّم
- **أوامر Packet Tracer**: 22 قسم، منها الراوتر والسويتش و VLAN و STP و EtherChannel والتوجيه و DHCP و NAT و ACL و HSRP والوايرلس و IPv6
- **البروتوكولات**: أكثر من 40 موضوع، كل موضوع فيه التعريف وطريقة العمل ومثال
- **8 لابات تطبيقية** مع الحل وطريقة التحقق
- **10 أدلة لحل المشاكل** لأشهر الأعطال
- **قاموس مصطلحات إنجليزي-عربي** فيه أكثر من 100 مصطلح
- **جداول مراجعة**: جدول CIDR، والمنافذ (Ports)، وقيم الـ AD، والتايمرز، والطريقة السريعة للسبنتة
- **بحث** في كل المحتوى

### 🎯 التدريب
- **تمارين سبنتة** لا تنتهي، 10 أنواع أسئلة، مع الحل ووقت الإجابة
- **اختبار CCNA**: 95 سؤال على الأقسام الستة، مع **محاكاة اختبار من 20 سؤال** وتقرير بالنتيجة
- **64 بطاقة مراجعة** (Flashcards) مع تتبّع البطاقات اللي حفظتها

### 📈 التقدّم
- **خطة المذاكرة**: مواضيع اختبار CCNA 200-301 الرسمية، تعلّم على كل موضوع تخلصه
- **إحصائياتك** لكل قسم، مع توصية بالقسم اللي يحتاج تركيز أكثر
- **مؤقت مذاكرة** (Pomodoro)، وعد تنازلي لموعد الاختبار، وعدد الأيام المتتالية اللي ذاكرت فيها

---

## صور من البرنامج

| Config Builder | CCNA Quiz | Glossary EN-AR |
|---|---|---|
| ![](resources/config_builder.png) | ![](resources/quiz.png) | ![](resources/glossary.png) |

---

## التشغيل

1. حمّل ملف `CCNA_Companion.exe`
2. شغّله مباشرة، ما يحتاج تثبيت
3. إذا ظهر لك تحذير **Windows SmartScreen** فهذا لأن الملف غير موقّع رقمياً. اضغط **More info** ثم **Run anyway**

> التقدم ينحفظ في: `%APPDATA%\CCNA Companion\progress.txt`

### اختصارات لوحة المفاتيح
| المفتاح | الوظيفة |
|---|---|
| `Enter` | تنفيذ الحساب، أو فحص الإجابة، أو الانتقال للسؤال التالي، أو قلب البطاقة |
| `1` - `4` | اختيار إجابة في اختبار CCNA |
| `Tab` | التنقل بين الحقول |
| `Ctrl + A` ثم `Ctrl + C` | نسخ أي نتيجة |

---

## البناء من الكود المصدري

المتطلبات: **مترجم يدعم C++17** مثل MinGW-w64 (عن طريق MSYS2) أو GCC 8 وأحدث.

### على ويندوز (MSYS2 / MinGW-w64)
```bash
windres resources/app.rc -O coff -o app.res
g++ -std=c++17 -O2 -municode -mwindows -static ccna_companion.cpp app.res -o CCNA_Companion.exe -lcomctl32 -lcomdlg32 -lshell32 -lgdi32
```

### من لينكس (Cross-compile)
```bash
x86_64-w64-mingw32-windres resources/app.rc -O coff -o app.res
x86_64-w64-mingw32-g++ -std=c++17 -O2 -municode -mwindows -static ccna_companion.cpp app.res -o CCNA_Companion.exe -lcomctl32 -lcomdlg32 -lshell32 -lgdi32
```

---

## هيكل المشروع

```
├── ccna_companion.cpp      # الكود الكامل (ملف واحد)
├── CCNA_Companion.exe      # البرنامج الجاهز
├── resources/
│   ├── app.rc              # ملف الموارد (الأيقونة + معلومات الإصدار)
│   ├── app.manifest        # Visual styles + DPI awareness
│   ├── app.ico             # الأيقونة
│   └── *.png               # صور الواجهة
├── LICENSE
└── README.md
```

### أجزاء الكود في `ccna_companion.cpp`
| الجزء | المحتوى |
|---|---|
| **Part 1 - Networking engine** | حسابات IPv4/IPv6، والسبنتة، و VLSM، والتلخيص، والمحولات، ومولّد الأسئلة، ومولّد الكونفيق |
| **Part 2 - Reference content** | أوامر Packet Tracer والبروتوكولات |
| **Part 3 - Learning content** | بنك الأسئلة، والبطاقات، والقاموس، واللابات، وحل المشاكل، وخطة المذاكرة، والنصائح |
| **Part 4 - Windows GUI** | الواجهة والتنقل ومحرك الاختبارات والمؤقت وحفظ التقدم |

---

## ملاحظات
- مواضيع خطة المذاكرة مبنية على **CCNA 200-301 v1.1**. راجع [موقع Cisco](https://learningnetwork.cisco.com/s/ccna-exam-topics) لأي تحديث على المنهج.
- بعض الميزات المتقدمة، مثل DAI وأوامر الـ AP في الـ CLI، دعمها محدود في Packet Tracer، وهذا مذكور جنب كل أمر منها.
- البرنامج أداة مساعدة للتعلّم وما يغني عن المصادر الرسمية.

---

## الرخصة | License

المشروع مرخّص تحت [MIT License](LICENSE).

---

<div align="center">

صُنع بـ ❤️ لطلاب الشبكات | Made with C++17

</div>
