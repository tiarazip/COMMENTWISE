import {
  COMMENT_CATEGORIES,
  REWRITE_EXAMPLES,
} from '../data/commentDataset';
import {
  CommentAnalysisResult,
  CommentCategoryId,
  DetectedSignal,
  RewriteTone,
  RuleRewriteResult,
} from '../types/comment';

interface PatternRule {
  id: string;
  label: string;
  terms: string[];
  reason: string;
  skipIfNegated?: boolean;
}

const CRITICAL_RULES: PatternRule[] = [
  {
    id: 'threat_selfharm',
    label: 'Ancaman Kekerasan / Menyakiti Diri',
    terms: [
      'mati aja',
      'mending mati',
      'bunuh diri',
      'bunuh lo',
      'bunuh kamu',
      'tak bunuh',
      'gua bunuh',
      'gue bunuh',
      'hajar lo',
      'hajar kamu',
      'gebukin',
      'tunggu aja lo',
      'awas lo',
      'gua cari lo',
      'gue cari lo',
    ],
    reason:
      'Mengandung ancaman keselamatan atau dorongan menyakiti diri yang sangat berbahaya.',
  },
  {
    id: 'group_harassment',
    label: 'Ajakan Perundungan Berkelompok',
    terms: [
      'serbu akun',
      'serbu dia',
      'serbu ramai',
      'serbu rame',
      'ramai-ramai',
      'rame-rame',
      'serang akun',
      'hujat bareng',
      'bully aja',
      'keroyok',
      'viralkan akun',
      'viralin akun',
      'report rame',
      'hancurin hidupnya',
    ],
    reason:
      'Mengajak atau mendorong banyak orang menyerang individu tertentu termasuk pola cyberbullying.',
  },
  {
    id: 'doxxing_privacy',
    label: 'Pelanggaran Privasi / Doxxing',
    terms: [
      'sebarin nomor',
      'sebar nomor',
      'bocorin nomor',
      'spill nomor',
      'spil nomor',
      'alamat rumahnya',
      'alamat rumah',
      'spill alamat',
      'spil alamat',
      'sebarin alamat',
      'sebar alamat',
      'bocorin data',
      'sebar data pribadi',
      'sebarin data',
      'doxxing',
      'doxing',
      'sebarin fotonya',
      'sebar foto pribadinya',
      'viralkan wajahnya',
    ],
    reason:
      'Membagikan atau mengajak menyebarkan data pribadi orang lain tanpa izin melanggar privasi dan membahayakan keselamatan.',
  },
];

const HIGH_RISK_RULES: PatternRule[] = [
  {
    id: 'profanity_insult',
    label: 'Kata Kasar & Makian',
    terms: [
      'bodoh',
      'goblok',
      'tolol',
      'bego',
      'idiot',
      'anjing',
      'anjg',
      'bangsat',
      'bgst',
      'brengsek',
      'bajingan',
      'keparat',
      'sialan',
      'bacot',
      'bacod',
      'sampah',
      'tai',
      'taik',
      'asu',
      'babi',
      'kontol',
      'memek',
      'ngentot',
      'jancok',
      'jancuk',
      'kampret',
      'pecundang',
      'otak kosong',
      'otak udang',
      'mental lemah',
    ],
    reason:
      'Menggunakan kata kasar atau makian yang merendahkan martabat orang lain dan tidak relevan dengan diskusi.',
    skipIfNegated: true,
  },
  {
    id: 'personal_attack',
    label: 'Serangan Personal (Ad Hominem)',
    terms: [
      'nggak punya bakat',
      'ga punya bakat',
      'gak punya bakat',
      'tidak punya bakat',
      'nggak becus',
      'ga becus',
      'gak becus',
      'tidak becus',
      'nggak berguna',
      'ga berguna',
      'gak berguna',
      'tidak berguna',
      'nggak layak',
      'ga layak',
      'gak layak',
      'tidak layak',
      'tidak pantas punya akun',
      'nggak pantas',
      'sok pintar',
      'sok pinter',
      'sok suci',
      'sok tahu',
      'sok tau',
      'sok jago',
      'jelek banget',
      'ancur banget',
      'hancur banget',
      'kampungan',
      'norak banget',
      'dasar netizen',
    ],
    reason:
      'Menyerang kemampuan, karakter, atau harga diri pembuatnya secara personal alih-alih membahas isi karya atau argumen.',
    skipIfNegated: true,
  },
  {
    id: 'body_shaming',
    label: 'Ejekan Fisik (Body Shaming)',
    terms: [
      'muka lo',
      'muka kamu',
      'muka kayak',
      'wajah kayak',
      'tampang lo',
      'tampang kayak',
      'gendut banget',
      'gembrot',
      'kurus kering',
      'kerempeng',
      'item dekil',
      'jelek amat',
      'fisik lo',
      'badan lo',
    ],
    reason:
      'Menilai atau mengejek penampilan fisik seseorang tidak etis, tidak relevan, dan dapat menimbulkan luka psikologis.',
  },
];

const WARNING_RULES: PatternRule[] = [
  {
    id: 'blaming_dismissive',
    label: 'Nada Menyalahkan / Menolak Sepihak',
    terms: [
      'tidak masuk akal',
      'nggak masuk akal',
      'gak masuk akal',
      'ga masuk akal',
      'ngawur',
      'asal bunyi',
      'asbun',
      'makanya latihan',
      'makanya baca',
      'makanya mikir',
      'mikir dong',
      'pake otak',
      'pakai otak',
      'gara-gara kamu',
      'gara gara kamu',
      'gara-gara lo',
      'gara gara lo',
      'salah kamu sendiri',
      'salah lo sendiri',
      'kerja yang bener',
      'kerja yang benar',
      'sebelum pamer',
      'belajar dulu',
    ],
    reason:
      'Kalimat bernada menyalahkan atau menolak secara sepihak sehingga mudah memicu defensif dan menutup ruang diskusi.',
  },
  {
    id: 'sarcasm_belittling',
    label: 'Sarkasme / Meremehkan',
    terms: [
      'cuma segini',
      'segini doang',
      'gitu aja',
      'begitu aja',
      'mending hapus',
      'hapus aja',
      'tutup akun',
      'ngapain dipost',
      'ngapain diupload',
      'ngapain bikin',
      'baper',
      'baperan',
      'lebay',
      'terlalu sensitif',
      'cringe',
      'alay',
      'norak',
      'percuma',
      'nyusahin',
      'ngerepotin',
      'nggak asik',
      'ga asik',
      'gak asik',
      'malu-maluin',
      'bikin malu',
      'aneh banget',
      'jelek',
    ],
    reason:
      'Mengandung ungkapan yang meremehkan usaha, perasaan, atau karya orang lain di ruang publik.',
    skipIfNegated: true,
  },
  {
    id: 'targeting_person',
    label: 'Melabeli Pribadi Lawan Bicara',
    terms: [
      'dasar kamu',
      'dasar lo',
      'dasar lu',
      'orang kayak kamu',
      'orang sepertimu',
      'orang kayak lo',
      'tipe orang kayak',
      'kamu memang',
      'lo tuh memang',
    ],
    reason:
      'Mengarahkan penilaian ke label pribadi lawan bicara daripada ke topik atau perilaku spesifik.',
  },
];

const CONSTRUCTIVE_MARKERS = [
  'menurutku',
  'menurut saya',
  'saran',
  'masukan',
  'mungkin bisa',
  'mungkin lebih',
  'coba',
  'lebih baik',
  'sebaiknya',
  'supaya',
  'agar',
  'karena',
  'alasan',
  'data',
  'referensi',
  'tetapi',
  'namun',
  'tapi',
  'hanya saja',
  'kurang jelas',
  'kurang cocok',
  'kurang kuat',
  'terlalu kecil',
  'terlalu padat',
  'tata letak',
  'layout',
  'kontras',
  'warna',
  'font',
  'diskusikan',
  'sudut pandang',
  'pandangan berbeda',
  'pandangan yang berbeda',
  'kurang setuju',
  'tidak setuju',
  'berbeda pendapat',
  'bisa ditingkatkan',
  'diperbesar',
  'dirapikan',
  'diperbaiki',
  'evaluasi',
  'solusi',
];

const POSITIVE_MARKERS = [
  'terima kasih',
  'makasih',
  'keren',
  'bagus',
  'hebat',
  'mantap',
  'semangat',
  'inspiratif',
  'membantu',
  'bermanfaat',
  'suka',
  'salut',
  'apresiasi',
  'rapi',
  'menarik',
  'jelas',
  'maaf',
  'permisi',
  'izin',
  'boleh',
  'tolong',
  'semoga',
  'turut prihatin',
  'setuju',
  'respect',
  'sukses',
  'menghargai',
  'keren banget',
  'bagus banget',
];

const AMBIGUOUS_SHORT_PATTERNS = [
  'serius nih',
  'seriusan',
  'masa sih',
  'oh gitu',
  'ya udah',
  'yaudah',
  'terserah',
  'apaan sih',
  'apaan tuh',
  'hah',
  'dih',
  'lah',
];

const NEGATION_WORDS = ['tidak', 'bukan', 'jangan', 'nggak', 'enggak', 'gak', 'ga', 'gk'];

function normalizeForMatching(text: string): string {
  const lower = text.toLowerCase();
  // Replace common leetspeak digits inside words
  const deLeet = lower.replace(/[a-z0-9]+/g, (word) => {
    if (/^\d+$/.test(word)) return word;
    return word
      .replace(/0/g, 'o')
      .replace(/1/g, 'i')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't');
  });
  // Collapse 3+ repeated letters (e.g., "bodoooh" -> "bodoh")
  return deLeet.replace(/([a-z])\1{2,}/g, '$1');
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findMatchedTerms(
  normalizedText: string,
  terms: string[],
  skipIfNegated = false
): string[] {
  const matched: string[] = [];

  for (const term of terms) {
    const pattern = new RegExp(`(?<![a-z0-9])${escapeRegExp(term)}(?![a-z0-9])`, 'gi');
    let match: RegExpExecArray | null;
    let foundValid = false;

    while ((match = pattern.exec(normalizedText)) !== null) {
      if (skipIfNegated) {
        const before = normalizedText.slice(Math.max(0, match.index - 18), match.index).trim();
        const prevWord = before.split(/\s+/).pop() || '';
        if (NEGATION_WORDS.includes(prevWord)) {
          continue;
        }
      }
      foundValid = true;
      break;
    }

    if (foundValid) {
      matched.push(term);
    }
  }

  return matched;
}

function detectAllCaps(rawText: string): boolean {
  const letters = rawText.match(/[A-Za-z]/g) || [];
  if (letters.length < 10) return false;
  const upperCount = letters.filter((ch) => ch === ch.toUpperCase()).length;
  return upperCount / letters.length >= 0.65;
}

function detectAggressivePunctuation(rawText: string): string[] {
  const found: string[] = [];
  if (/!{2,}/.test(rawText)) found.push('tanda seru berulang (!!)');
  if (/\?{2,}/.test(rawText)) found.push('tanda tanya berulang (??)');
  if (/[?!]{2,}/.test(rawText) && !found.length) found.push('tanda baca campuran (?!)');
  return found;
}

function computeTokenSimilarity(a: string, b: string): number {
  const tokensA = new Set(
    normalizeForMatching(a)
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((t) => t.length > 2)
  );
  const tokensB = new Set(
    normalizeForMatching(b)
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((t) => t.length > 2)
  );
  if (tokensA.size === 0 || tokensB.size === 0) return 0;

  let overlap = 0;
  tokensA.forEach((token) => {
    if (tokensB.has(token)) overlap += 1;
  });

  return overlap / Math.max(tokensA.size, tokensB.size);
}

function findClosestDatasetExample(rawText: string) {
  let best = null as (typeof REWRITE_EXAMPLES)[number] | null;
  let bestScore = 0;

  for (const example of REWRITE_EXAMPLES) {
    const score = computeTokenSimilarity(rawText, example.original);
    if (score > bestScore) {
      bestScore = score;
      best = example;
    }
  }

  return bestScore >= 0.55 ? best : null;
}

function buildContextualRewrites(
  rawText: string,
  normalizedText: string,
  categoryId: CommentCategoryId,
  signals: DetectedSignal[]
): Record<RewriteTone, string> {
  // 1. Jika sangat mirip dengan contoh di dataset, gunakan referensi terkurasi
  const matchedExample = findClosestDatasetExample(rawText);
  if (matchedExample && categoryId !== 'positif' && categoryId !== 'kritik_konstruktif') {
    return {
      empatik: matchedExample.improved,
      konstruktif: matchedExample.alternativeImproved,
      netral: `Menurutku kita bisa membahas hal ini secara lebih tenang dan saling menghargai. ${matchedExample.improved}`,
    };
  }

  // 2. Jika komentar sudah baik/aman
  if (categoryId === 'positif') {
    return {
      empatik: rawText.trim(),
      konstruktif: `${rawText.trim()} Jika ada bagian yang ingin didiskusikan lebih lanjut, aku siap ikut menyimak.`,
      netral: rawText.trim(),
    };
  }

  if (categoryId === 'kritik_konstruktif') {
    return {
      empatik: `Terima kasih sudah berbagi. ${rawText.trim()}`,
      konstruktif: rawText.trim(),
      netral: rawText.trim(),
    };
  }

  const signalIds = new Set(signals.map((s) => s.id));

  // 3. Kasus kritis: doxxing / ajakan bully / ancaman
  if (signalIds.has('doxxing_privacy') || signalIds.has('group_harassment') || signalIds.has('threat_selfharm')) {
    return {
      empatik:
        'Aku memahami situasinya memancing emosi, tetapi mari kita tetap tenang dan tidak menyerang pribadi maupun menyebarkan data pribadi siapa pun.',
      konstruktif:
        'Jika memang ada pelanggaran aturan, sebaiknya kita simpan bukti seperlunya dan gunakan fitur pelaporan resmi di platform tanpa mengajak serangan massal.',
      netral:
        'Mari selesaikan masalah ini melalui jalur moderasi atau fitur laporkan yang tersedia, bukan dengan ancaman atau penyebaran data pribadi.',
    };
  }

  // 4. Kasus body shaming
  if (signalIds.has('body_shaming')) {
    return {
      empatik:
        'Keren sudah berani tampil dan berbagi konten! Mari fokus mengapresiasi isi pesan yang disampaikan.',
      konstruktif:
        'Jika ingin memberi masukan, fokuskan pada kualitas materi atau penyampaian kontennya, bukan pada penampilan fisik pembuatnya.',
      netral:
        'Terima kasih sudah berbagi konten ini. Penampilan fisik setiap orang patut dihormati dan tidak perlu dijadikan bahan ejekan.',
    };
  }

  // 5. Deteksi topik kontekstual untuk rewrite rule-based yang relevan
  const isWorkOrDesign = /(gambar|desain|poster|layout|karya|video|konten|tulisan|presentasi|slide|warna|font)/i.test(
    normalizedText
  );
  const isOpinionOrDebate = /(pendapat|opini|argumen|setuju|masuk akal|komentar|diskusi|teori|pemikiran)/i.test(
    normalizedText
  );
  const isTeamOrTask = /(tugas|kelompok|kerja|telat|deadline|tim|presentasi|proyek|project)/i.test(
    normalizedText
  );
  const isFailureOrSad = /(gagal|kalah|lomba|ngeluh|sedih|kecewa|menangis|malu)/i.test(
    normalizedText
  );
  const isJokeOrSensitive = /(baper|sensitif|canda|bercanda|becanda|tersinggung)/i.test(
    normalizedText
  );

  if (isWorkOrDesign) {
    return {
      empatik:
        'Terima kasih sudah berani membagikan karyamu! Menurutku masih ada beberapa detail visual yang bisa ditingkatkan lagi agar hasilnya makin maksimal.',
      konstruktif:
        'Secara keseluruhan idenya sudah terlihat, tetapi bagian tata letak dan keterbacaannya bisa dirapikan lagi supaya pesannya lebih mudah dipahami.',
      netral:
        'Menurutku karya ini masih bisa dikembangkan di beberapa bagian teknis. Semoga masukan ini membantu untuk revisi berikutnya.',
    };
  }

  if (isOpinionOrDebate) {
    return {
      empatik:
        'Aku menghargai pendapatmu, meski aku punya sudut pandang yang berbeda. Boleh kita diskusikan bersama?',
      konstruktif:
        'Aku kurang setuju dengan bagian tersebut karena menurutku masih perlu didukung alasan atau data yang lebih kuat. Bagaimana pandanganmu?',
      netral:
        'Aku melihat topik ini dari sudut pandang berbeda. Mari kita bahas berdasarkan argumen masing-masing secara objektif.',
    };
  }

  if (isTeamOrTask) {
    return {
      empatik:
        'Halo, tenggat tugas kita sudah dekat. Apakah ada kendala di bagian ini supaya kita bisa saling bantu menyelesaikannya?',
      konstruktif:
        'Progres bagian ini masih perlu dikejar agar tidak melewati tenggat. Yuk kita atur ulang pembagian langkahnya supaya selesai tepat waktu.',
      netral:
        'Bagian tugas ini perlu segera diselesaikan sesuai jadwal. Mari kita koordinasikan langkah tercepatnya bersama.',
    };
  }

  if (isFailureOrSad) {
    return {
      empatik:
        'Turut prihatin atas hasil kali ini. Wajar merasa kecewa, semoga pengalaman ini bisa jadi pelajaran berharga untuk kesempatan berikutnya.',
      konstruktif:
        'Tetap semangat ya! Kalau sudah siap, pengalaman ini bisa dijadikan bahan evaluasi latihan agar persiapan berikutnya makin matang.',
      netral:
        'Kegagalan adalah bagian dari proses belajar. Semoga di kesempatan berikutnya hasilnya bisa lebih baik.',
    };
  }

  if (isJokeOrSensitive) {
    return {
      empatik:
        'Maaf ya kalau ucapanku tadi terasa kurang nyaman. Aku menghargai batasanmu dan akan lebih hati-hati lain kali.',
      konstruktif:
        'Terima kasih sudah menyampaikan ketidaknyamananmu secara terbuka. Aku akan memastikan candaan tidak melewati batas lagi.',
      netral:
        'Aku tidak bermaksud menyinggung. Mari kita jaga percakapan tetap nyaman bagi semua pihak.',
    };
  }

  if (signalIds.has('ambiguous_short')) {
    return {
      empatik:
        'Wah, serius nih? Boleh ceritakan sedikit konteksnya supaya aku tidak salah paham?',
      konstruktif:
        'Boleh dijelaskan lebih detail maksudnya? Aku ingin memastikan pemahamanku sudah sesuai konteks.',
      netral:
        'Maaf, boleh minta kejelasan konteksnya agar diskusi kita nyambung?',
    };
  }

  // Default fallback rewrite untuk komentar kasar / kurang santun umum
  return {
    empatik:
      'Aku memahami maksud yang ingin disampaikan, tetapi mungkin kita bisa membahasnya dengan bahasa yang lebih tenang dan saling menghargai.',
    konstruktif:
      'Menurutku ada hal yang perlu dievaluasi di sini. Akan lebih membantu jika kita membahas poin spesifiknya disertai saran perbaikan.',
    netral:
      'Aku punya pandangan yang sedikit berbeda mengenai hal ini. Mari kita diskusikan secara baik-baik dan fokus pada topiknya.',
  };
}

export function analyzeComment(rawInput: string): CommentAnalysisResult {
  const originalComment = rawInput.trim();
  const normalized = normalizeForMatching(originalComment);

  const detectedSignals: DetectedSignal[] = [];

  // 1. Deteksi sinyal kritis (perundungan, ancaman, doxxing)
  for (const rule of CRITICAL_RULES) {
    const matched = findMatchedTerms(normalized, rule.terms, rule.skipIfNegated);
    if (matched.length > 0) {
      detectedSignals.push({
        id: rule.id,
        label: rule.label,
        severity: 'kritis',
        matchedTerms: matched,
        reason: rule.reason,
      });
    }
  }

  // 2. Deteksi sinyal risiko tinggi (kata kasar, serangan personal, body shaming)
  for (const rule of HIGH_RISK_RULES) {
    const matched = findMatchedTerms(normalized, rule.terms, rule.skipIfNegated);
    if (matched.length > 0) {
      detectedSignals.push({
        id: rule.id,
        label: rule.label,
        severity: 'tinggi',
        matchedTerms: matched,
        reason: rule.reason,
      });
    }
  }

  // 3. Deteksi sinyal waspada (menyalahkan, sarkasme, pelabelan pribadi)
  for (const rule of WARNING_RULES) {
    const matched = findMatchedTerms(normalized, rule.terms, rule.skipIfNegated);
    if (matched.length > 0) {
      detectedSignals.push({
        id: rule.id,
        label: rule.label,
        severity: 'waspada',
        matchedTerms: matched,
        reason: rule.reason,
      });
    }
  }

  // 4. Deteksi gaya penulisan agresif (ALL CAPS & tanda baca berulang)
  if (detectAllCaps(originalComment)) {
    detectedSignals.push({
      id: 'all_caps',
      label: 'Penggunaan Huruf Kapital Berlebihan (ALL CAPS)',
      severity: 'waspada',
      matchedTerms: ['HURUF KAPITAL PENUH'],
      reason:
        'Dalam etika komunikasi digital, teks berhuruf kapital penuh terbaca seperti berteriak atau meluapkan kemarahan.',
    });
  }

  const aggressivePunct = detectAggressivePunctuation(originalComment);
  if (aggressivePunct.length > 0) {
    detectedSignals.push({
      id: 'aggressive_punctuation',
      label: 'Tanda Baca Berlebihan',
      severity: 'waspada',
      matchedTerms: aggressivePunct,
      reason:
        'Tanda seru atau tanda tanya berulang dapat membuat komentar terasa agresif, mendesak, atau membentak.',
    });
  }

  // 5. Deteksi sinyal positif & kritik konstruktif
  const constructiveMatches = findMatchedTerms(normalized, CONSTRUCTIVE_MARKERS);
  const positiveMatches = findMatchedTerms(normalized, POSITIVE_MARKERS);
  const wordCount = normalized.split(/\s+/).filter(Boolean).length;
  const ambiguousMatches =
    wordCount <= 4 ? findMatchedTerms(normalized, AMBIGUOUS_SHORT_PATTERNS) : [];

  const hasCritical = detectedSignals.some((s) => s.severity === 'kritis');
  const hasHigh = detectedSignals.some((s) => s.severity === 'tinggi');
  const hasWarning = detectedSignals.some((s) => s.severity === 'waspada');

  // Filter: jika hanya tanda baca berulang tapi bernada sangat positif (mis. "Keren banget!!"), jangan jadikan warning
  const onlyPunctuationWarning =
    !hasCritical &&
    !hasHigh &&
    detectedSignals.length === 1 &&
    detectedSignals[0].id === 'aggressive_punctuation' &&
    positiveMatches.length > 0;

  if (onlyPunctuationWarning) {
    detectedSignals.length = 0;
  }

  let categoryId: CommentCategoryId;
  let ethicsScore: number;
  let isMixedFeedback = false;

  if (hasCritical) {
    categoryId = 'perundungan_ancaman';
    const penalty = detectedSignals.length * 8;
    ethicsScore = Math.max(5, 22 - penalty);
  } else if (hasHigh) {
    categoryId = 'komentar_kasar';
    isMixedFeedback = constructiveMatches.length >= 1;
    const highCount = detectedSignals.filter((s) => s.severity === 'tinggi').length;
    const warnCount = detectedSignals.filter((s) => s.severity === 'waspada').length;
    ethicsScore = Math.max(15, 42 - highCount * 9 - warnCount * 4 + (isMixedFeedback ? 5 : 0));
  } else if (hasWarning && !onlyPunctuationWarning) {
    categoryId = 'perlu_diperhalus';
    const warnCount = detectedSignals.length;
    ethicsScore = Math.max(45, 68 - (warnCount - 1) * 7 + (constructiveMatches.length > 0 ? 4 : 0));
  } else if (ambiguousMatches.length > 0 && positiveMatches.length === 0 && constructiveMatches.length === 0) {
    categoryId = 'perlu_diperhalus';
    detectedSignals.push({
      id: 'ambiguous_short',
      label: 'Komentar Singkat & Ambigu',
      severity: 'waspada',
      matchedTerms: ambiguousMatches,
      reason:
        'Komentar terlalu singkat tanpa konteks tertulis sehingga mudah disalahartikan sebagai sindiran atau nada ketus.',
    });
    ethicsScore = 66;
  } else if (constructiveMatches.length >= 2 || (constructiveMatches.length >= 1 && /(kurang|terlalu|tidak setuju|berbeda|perbaiki|tingkatkan|rapikan|perbesar)/i.test(normalized))) {
    categoryId = 'kritik_konstruktif';
    ethicsScore = Math.min(98, 86 + constructiveMatches.length * 2 + (positiveMatches.length > 0 ? 4 : 0));
  } else if (positiveMatches.length > 0) {
    categoryId = 'positif';
    ethicsScore = Math.min(100, 90 + positiveMatches.length * 2);
  } else {
    categoryId = 'positif';
    ethicsScore = 84;
  }

  const categoryMeta =
    COMMENT_CATEGORIES.find((c) => c.id === categoryId) || COMMENT_CATEGORIES[0];

  // Susun penjelasan mengapa perlu diperbaiki (atau mengapa sudah baik)
  const whyNeedsImprovement: string[] = [];

  if (categoryId === 'perundungan_ancaman') {
    whyNeedsImprovement.push(
      'Komentar ini mengandung indikasi perundungan, ancaman, atau pelanggaran privasi yang dapat membahayakan korban secara psikologis maupun nyata.'
    );
    whyNeedsImprovement.push(
      'Di ruang digital, ajakan menyerang beramai-ramai dan penyebaran data pribadi (doxxing) melanggar etika komunikasi sekaligus berpotensi melanggar hukum.'
    );
  } else if (categoryId === 'komentar_kasar') {
    if (isMixedFeedback) {
      whyNeedsImprovement.push(
        'Komentar ini sebenarnya memuat masukan yang relevan, tetapi tercampur dengan serangan personal atau kata kasar sehingga pesan baiknya tidak akan diterima dengan baik.'
      );
    } else {
      whyNeedsImprovement.push(
        'Komentar menyerang pribadi atau menggunakan kata kasar, bukan memberikan masukan yang dapat membantu perbaikan.'
      );
    }
    whyNeedsImprovement.push(
      'Serangan terhadap harga diri atau kemampuan seseorang dapat menurunkan rasa aman di ruang diskusi dan memicu konflik berkepanjangan.'
    );
  } else if (categoryId === 'perlu_diperhalus') {
    whyNeedsImprovement.push(
      'Nada penyampaian masih terasa ketus, menyalahkan, meremehkan, atau rawan disalahartikan karena komunikasi teks tidak memiliki intonasi suara dan ekspresi wajah.'
    );
    whyNeedsImprovement.push(
      'Mengubah sudut pandang menjadi lebih tenang dan spesifik akan membuat pendapatmu lebih dihargai tanpa menyakiti penerima.'
    );
  } else if (categoryId === 'kritik_konstruktif') {
    whyNeedsImprovement.push(
      'Komentarmu sudah berfokus pada aspek karya, ide, atau alasan yang spesifik tanpa menyerang pribadi pembuatnya.'
    );
    whyNeedsImprovement.push(
      'Tidak ditemukan kata kasar atau nada agresif. Kamu tetap bisa menambahkan apresiasi singkat agar penerima makin terbuka menerima masukan.'
    );
  } else {
    whyNeedsImprovement.push(
      'Komentarmu menggunakan bahasa yang sopan, aman, dan tidak mengandung unsur penghinaan, ancaman, maupun serangan personal.'
    );
    if (positiveMatches.length === 0) {
      whyNeedsImprovement.push(
        'Komentar bersifat netral. Pastikan konteksnya jelas agar tidak menimbulkan salah paham bagi pembaca lain.'
      );
    }
  }

  // Tambahkan alasan spesifik dari tiap sinyal yang terdeteksi
  for (const sig of detectedSignals) {
    if (!whyNeedsImprovement.includes(sig.reason)) {
      whyNeedsImprovement.push(sig.reason);
    }
  }

  const tipsByCategory: Record<CommentCategoryId, string[]> = {
    positif: [
      'Pertahankan kebiasaan memberi apresiasi dan bahasa yang santun.',
      'Pastikan komentar relevan dengan topik yang sedang dibahas.',
    ],
    kritik_konstruktif: [
      'Gunakan pola "Apresiasi + Masukan Spesifik + Saran" agar kritik mudah diterima.',
      'Tetap jaga diskusi berfokus pada karya atau argumen, bukan orangnya.',
    ],
    perlu_diperhalus: [
      'Gunakan kalimat "Menurutku..." atau "Aku punya pandangan berbeda..." agar tidak terkesan menghakimi.',
      'Hindari huruf kapital penuh (ALL CAPS) dan tanda baca berulang (!! / ??).',
      'Baca ulang komentarmu seolah-olah kamu yang menerimanya sebelum menekan tombol kirim.',
    ],
    komentar_kasar: [
      'Berhenti sejenak sebelum membalas jika sedang emosi — jangan mengetik saat marah.',
      'Pisahkan ketidaksukaan terhadap karya/ide dari penghinaan terhadap pribadi orangnya.',
      'Ganti kata kasar dengan penjelasan objektif tentang bagian apa yang kurang sesuai menurutmu.',
    ],
    perundungan_ancaman: [
      'Jangan pernah mengirimkan ancaman, ajakan menyerang akun lain, atau menyebarkan data pribadi (doxxing).',
      'Jika kamu menghadapi konten bermasalah, gunakan fitur Laporkan / Blokir daripada main hakim sendiri.',
      'Ingat bahwa selalu ada manusia nyata di balik setiap akun media sosial.',
    ],
  };

  const summaryByCategory: Record<CommentCategoryId, string> = {
    positif:
      'Komentar tergolong aman dan santun. Kamu sudah menjaga etika komunikasi digital dengan baik.',
    kritik_konstruktif:
      'Komentar tergolong kritik konstruktif yang sehat — menyampaikan masukan atau perbedaan pendapat tanpa menyerang pribadi.',
    perlu_diperhalus:
      'Komentar berpotensi menyinggung atau memicu salah paham. Sebaiknya perhalus nada dan pilihan katanya sebelum dikirim.',
    komentar_kasar: isMixedFeedback
      ? 'Terdeteksi kritik yang tercampur serangan personal/kata kasar. Pisahkan masukan teknis dari kalimat yang merendahkan.'
      : 'Terdeteksi kata kasar atau serangan personal. Komentar ini tidak etis untuk dipublikasikan dan sangat disarankan untuk diubah.',
    perundungan_ancaman:
      'Peringatan kritis! Terdeteksi indikasi perundungan berkelompok, ancaman, atau pelanggaran privasi. Jangan kirim komentar ini.',
  };

  const suggestedRewrites = buildContextualRewrites(
    originalComment,
    normalized,
    categoryId,
    detectedSignals
  );

  return {
    originalComment,
    categoryId,
    categoryName: categoryMeta.name,
    riskLevel: categoryMeta.riskLevel,
    ethicsScore,
    summary: summaryByCategory[categoryId],
    whyNeedsImprovement,
    detectedSignals,
    suggestedRewrites,
    tips: tipsByCategory[categoryId],
    isMixedFeedback,
  };
}

export function rewriteCommentRuleBased(rawInput: string): RuleRewriteResult {
  const analysis = analyzeComment(rawInput);
  const needsRewrite =
    analysis.categoryId === 'perlu_diperhalus' ||
    analysis.categoryId === 'komentar_kasar' ||
    analysis.categoryId === 'perundungan_ancaman';

  const changesApplied: string[] = [];
  const signalIds = new Set(analysis.detectedSignals.map((s) => s.id));

  if (!needsRewrite) {
    changesApplied.push(
      'Komentar sudah tergolong santun/konstruktif sehingga tidak memerlukan perubahan besar.'
    );
    changesApplied.push(
      'Variasi kalimat di samping dapat digunakan jika ingin menambah nuansa empati atau ruang diskusi.'
    );
  } else {
    if (signalIds.has('all_caps')) {
      changesApplied.push('Menghilangkan huruf kapital penuh (ALL CAPS) agar tidak terkesan membentak.');
    }
    if (signalIds.has('aggressive_punctuation')) {
      changesApplied.push('Menghapus tanda seru/tanya berlebihan agar intonasi teks lebih tenang.');
    }
    if (signalIds.has('profanity_insult') || signalIds.has('personal_attack')) {
      changesApplied.push('Menghapus kata kasar dan serangan personal terhadap harga diri lawan bicara.');
    }
    if (signalIds.has('body_shaming')) {
      changesApplied.push('Menghilangkan ejekan fisik dan mengalihkan fokus ke apresiasi atau isi konten.');
    }
    if (signalIds.has('blaming_dismissive') || signalIds.has('sarcasm_belittling')) {
      changesApplied.push('Mengubah nada menyalahkan/meremehkan menjadi pernyataan sudut pandang yang objektif.');
    }
    if (signalIds.has('doxxing_privacy') || signalIds.has('group_harassment') || signalIds.has('threat_selfharm')) {
      changesApplied.push('Menghapus ancaman, ajakan serangan massal, dan pelanggaran privasi; mengarahkan ke jalur moderasi resmi.');
    }
    if (signalIds.has('ambiguous_short')) {
      changesApplied.push('Menambahkan konteks dan klarifikasi sopan agar kalimat singkat tidak disalahartikan.');
    }
    changesApplied.push('Menambahkan ruang dialog dan saran perbaikan yang menghargai penerima komentar.');
  }

  return {
    original: analysis.originalComment,
    rewritten: analysis.suggestedRewrites,
    analysis,
    changesApplied,
    needsRewrite,
  };
}
