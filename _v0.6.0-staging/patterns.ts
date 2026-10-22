import type { Pattern, ExfiltrationResult, SafePasteConfig } from './types'

// ── Validators ────────────────────────────────────────────────────────────────
// Ported verbatim (semantics) from REFERENCE_dlp.js. These close the SR-FP-*
// false-positive families (IBAN mod-97, Aadhaar Verhoeff, CPF, AU-TFN, GB-VAT,
// degenerate base64, CRYPTO_KEY hash-context, BIP-39 seed-phrase gate).

function isPureHex(s: string): boolean {
  return /^[a-f0-9]+$/i.test(s)
}

function isFalsePositiveApiMatch(match: string): boolean {
  const lower = String(match).toLowerCase()
  if (lower.startsWith('bearer ')) {
    const t = lower.slice(7).trim()
    return t.length >= 16 && isPureHex(t)
  }
  if (/^sk-|^pk-/i.test(match)) {
    const t = lower.replace(/^(sk|pk)-/, '').trim()
    return t.length >= 16 && isPureHex(t)
  }
  // NOTE (SDK v0.6.0 FIX): removed the extra
  //   `if (match.length === 40 && isPureHex(match)) return true`
  // branch that the SDK carried but REFERENCE_dlp.js does NOT. It caused
  // 40-char hex API matches to be dropped inconsistently with the reference.
  return false
}

function luhnValid(digitsOnly: string): boolean {
  if (digitsOnly.length !== 15 && digitsOnly.length !== 16) return false
  let sum = 0
  let alt = false
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let n = parseInt(digitsOnly[i]!, 10)
    if (Number.isNaN(n)) return false
    if (alt) { n *= 2; if (n > 9) n -= 9 }
    sum += n
    alt = !alt
  }
  return sum % 10 === 0
}

function validIpv4(match: string): boolean {
  const octets = match.split('.').map(Number)
  if (octets.length !== 4) return false
  if (octets[0] === 127 || octets[0] === 255) return false
  return octets.every((o) => o >= 0 && o <= 255)
}

function validCreditCard(match: string): boolean {
  const d = match.replace(/\D/g, '')
  return (d.length === 15 || d.length === 16) && luhnValid(d)
}

/** UK VAT mod-97 checksum (SR-FP-019). Strips prefix/spaces, validates first 9 digits. */
function vatGbValid(m: string): boolean {
  const digits = m.replace(/[A-Za-z\s]/g, '')
  if (!/^\d{9}(\d{3})?$/.test(digits)) return false
  const d = digits.slice(0, 9).split('').map(Number)
  const W = 8 * d[0]! + 7 * d[1]! + 6 * d[2]! + 5 * d[3]! + 4 * d[4]! + 3 * d[5]! + 2 * d[6]!
  const CD = d[7]! * 10 + d[8]!
  return (W + CD) % 97 === 0 || (W + 55 + CD) % 97 === 0
}

/** ISO 7064 mod-97 IBAN check (SR-FP-009). */
function ibanValid(m: string): boolean {
  const s = m.replace(/[\s-]/g, '').toUpperCase()
  if (s.length < 15 || s.length > 34) return false
  const rearranged = s.slice(4) + s.slice(0, 4)
  let num = ''
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0)
    num += code >= 65 && code <= 90 ? (code - 55).toString() : ch
  }
  let remainder = 0
  for (const ch of num) remainder = (remainder * 10 + parseInt(ch, 10)) % 97
  return remainder === 1
}

/** Verhoeff algorithm for Aadhaar check-digit validation (SR-FP-008). */
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]

function verhoeffValid(m: string): boolean {
  const d = m.replace(/[\s-]/g, '')
  if (d.length !== 12) return false
  let c = 0
  const rev = d.split('').reverse()
  for (let i = 0; i < rev.length; i++) {
    c = VERHOEFF_D[c]![VERHOEFF_P[i % 8]![parseInt(rev[i]!, 10)]!]!
  }
  return c === 0
}

/** Brazilian CPF two-check-digit validation (SR-FP-010). */
function cpfValid(m: string): boolean {
  const d = m.replace(/\D/g, '')
  if (d.length !== 11) return false
  if (/^(\d)\1{10}$/.test(d)) return false
  let sum = 0
  for (let i = 0; i < 9; i++) sum += parseInt(d[i]!, 10) * (10 - i)
  let r = (sum * 10) % 11
  if (r >= 10) r = 0
  if (r !== parseInt(d[9]!, 10)) return false
  sum = 0
  for (let i = 0; i < 10; i++) sum += parseInt(d[i]!, 10) * (11 - i)
  r = (sum * 10) % 11
  if (r >= 10) r = 0
  return r === parseInt(d[10]!, 10)
}

/** Australian TFN weighted-sum validation (SR-FP-011). */
const TFN_WEIGHTS = [1, 4, 3, 7, 5, 8, 6, 9, 10]
function tfnValid(m: string): boolean {
  const d = m.replace(/[\s-]/g, '')
  if (d.length !== 8 && d.length !== 9) return false
  const weights = d.length === 8 ? TFN_WEIGHTS.slice(0, 8) : TFN_WEIGHTS
  let sum = 0
  for (let i = 0; i < d.length; i++) sum += parseInt(d[i]!, 10) * weights[i]!
  return sum % 11 === 0
}

/**
 * Reject low-diversity 40-char runs (AWS_SECRET degenerate-base64 gate).
 * A genuine AWS secret uses ~30 distinct chars over 40; <15 distinct = banner
 * padding / repeats, not a secret.
 */
function isDegenerateBase64Like(m: string): boolean {
  return new Set(m).size < 15
}

// ── BIP-39 wordlist (SEED_PHRASE false-positive gate, SR-FP-013) ──────────────
// Full BIP-0039 English wordlist, 2048 words — copied verbatim from REFERENCE_dlp.js.
const BIP39_SET = new Set<string>([
  'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract', 'absurd', 'abuse', 'access', 'accident',
  'account', 'accuse', 'achieve', 'acid', 'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual',
  'adapt', 'add', 'addict', 'address', 'adjust', 'admit', 'adult', 'advance', 'advice', 'aerobic', 'affair', 'afford',
  'afraid', 'again', 'age', 'agent', 'agree', 'ahead', 'aim', 'air', 'airport', 'aisle', 'alarm', 'album',
  'alcohol', 'alert', 'alien', 'all', 'alley', 'allow', 'almost', 'alone', 'alpha', 'already', 'also', 'alter',
  'always', 'amateur', 'amazing', 'among', 'amount', 'amused', 'analyst', 'anchor', 'ancient', 'anger', 'angle', 'angry',
  'animal', 'ankle', 'announce', 'annual', 'another', 'answer', 'antenna', 'antique', 'anxiety', 'any', 'apart', 'apology',
  'appear', 'apple', 'approve', 'april', 'arch', 'arctic', 'area', 'arena', 'argue', 'arm', 'armed', 'armor',
  'army', 'around', 'arrange', 'arrest', 'arrive', 'arrow', 'art', 'artefact', 'artist', 'artwork', 'ask', 'aspect',
  'assault', 'asset', 'assist', 'assume', 'asthma', 'athlete', 'atom', 'attack', 'attend', 'attitude', 'attract', 'auction',
  'audit', 'august', 'aunt', 'author', 'auto', 'autumn', 'average', 'avocado', 'avoid', 'awake', 'aware', 'away',
  'awesome', 'awful', 'awkward', 'axis', 'baby', 'bachelor', 'bacon', 'badge', 'bag', 'balance', 'balcony', 'ball',
  'bamboo', 'banana', 'banner', 'bar', 'barely', 'bargain', 'barrel', 'base', 'basic', 'basket', 'battle', 'beach',
  'bean', 'beauty', 'because', 'become', 'beef', 'before', 'begin', 'behave', 'behind', 'believe', 'below', 'belt',
  'bench', 'benefit', 'best', 'betray', 'better', 'between', 'beyond', 'bicycle', 'bid', 'bike', 'bind', 'biology',
  'bird', 'birth', 'bitter', 'black', 'blade', 'blame', 'blanket', 'blast', 'bleak', 'bless', 'blind', 'blood',
  'blossom', 'blouse', 'blue', 'blur', 'blush', 'board', 'boat', 'body', 'boil', 'bomb', 'bone', 'bonus',
  'book', 'boost', 'border', 'boring', 'borrow', 'boss', 'bottom', 'bounce', 'box', 'boy', 'bracket', 'brain',
  'brand', 'brass', 'brave', 'bread', 'breeze', 'brick', 'bridge', 'brief', 'bright', 'bring', 'brisk', 'broccoli',
  'broken', 'bronze', 'broom', 'brother', 'brown', 'brush', 'bubble', 'buddy', 'budget', 'buffalo', 'build', 'bulb',
  'bulk', 'bullet', 'bundle', 'bunker', 'burden', 'burger', 'burst', 'bus', 'business', 'busy', 'butter', 'buyer',
  'buzz', 'cabbage', 'cabin', 'cable', 'cactus', 'cage', 'cake', 'call', 'calm', 'camera', 'camp', 'can',
  'canal', 'cancel', 'candy', 'cannon', 'canoe', 'canvas', 'canyon', 'capable', 'capital', 'captain', 'car', 'carbon',
  'card', 'cargo', 'carpet', 'carry', 'cart', 'case', 'cash', 'casino', 'castle', 'casual', 'cat', 'catalog',
  'catch', 'category', 'cattle', 'caught', 'cause', 'caution', 'cave', 'ceiling', 'celery', 'cement', 'census', 'century',
  'cereal', 'certain', 'chair', 'chalk', 'champion', 'change', 'chaos', 'chapter', 'charge', 'chase', 'chat', 'cheap',
  'check', 'cheese', 'chef', 'cherry', 'chest', 'chicken', 'chief', 'child', 'chimney', 'choice', 'choose', 'chronic',
  'chuckle', 'chunk', 'churn', 'cigar', 'cinnamon', 'circle', 'citizen', 'city', 'civil', 'claim', 'clap', 'clarify',
  'claw', 'clay', 'clean', 'clerk', 'clever', 'click', 'client', 'cliff', 'climb', 'clinic', 'clip', 'clock',
  'clog', 'close', 'cloth', 'cloud', 'clown', 'club', 'clump', 'cluster', 'clutch', 'coach', 'coast', 'coconut',
  'code', 'coffee', 'coil', 'coin', 'collect', 'color', 'column', 'combine', 'come', 'comfort', 'comic', 'common',
  'company', 'concert', 'conduct', 'confirm', 'congress', 'connect', 'consider', 'control', 'convince', 'cook', 'cool', 'copper',
  'copy', 'coral', 'core', 'corn', 'correct', 'cost', 'cotton', 'couch', 'country', 'couple', 'course', 'cousin',
  'cover', 'coyote', 'crack', 'cradle', 'craft', 'cram', 'crane', 'crash', 'crater', 'crawl', 'crazy', 'cream',
  'credit', 'creek', 'crew', 'cricket', 'crime', 'crisp', 'critic', 'crop', 'cross', 'crouch', 'crowd', 'crucial',
  'cruel', 'cruise', 'crumble', 'crunch', 'crush', 'cry', 'crystal', 'cube', 'culture', 'cup', 'cupboard', 'curious',
  'current', 'curtain', 'curve', 'cushion', 'custom', 'cute', 'cycle', 'dad', 'damage', 'damp', 'dance', 'danger',
  'daring', 'dash', 'daughter', 'dawn', 'day', 'deal', 'debate', 'debris', 'decade', 'december', 'decide', 'decline',
  'decorate', 'decrease', 'deer', 'defense', 'define', 'defy', 'degree', 'delay', 'deliver', 'demand', 'demise', 'denial',
  'dentist', 'deny', 'depart', 'depend', 'deposit', 'depth', 'deputy', 'derive', 'describe', 'desert', 'design', 'desk',
  'despair', 'destroy', 'detail', 'detect', 'develop', 'device', 'devote', 'diagram', 'dial', 'diamond', 'diary', 'dice',
  'diesel', 'diet', 'differ', 'digital', 'dignity', 'dilemma', 'dinner', 'dinosaur', 'direct', 'dirt', 'disagree', 'discover',
  'disease', 'dish', 'dismiss', 'disorder', 'display', 'distance', 'divert', 'divide', 'divorce', 'dizzy', 'doctor', 'document',
  'dog', 'doll', 'dolphin', 'domain', 'donate', 'donkey', 'donor', 'door', 'dose', 'double', 'dove', 'draft',
  'dragon', 'drama', 'drastic', 'draw', 'dream', 'dress', 'drift', 'drill', 'drink', 'drip', 'drive', 'drop',
  'drum', 'dry', 'duck', 'dumb', 'dune', 'during', 'dust', 'dutch', 'duty', 'dwarf', 'dynamic', 'eager',
  'eagle', 'early', 'earn', 'earth', 'easily', 'east', 'easy', 'echo', 'ecology', 'economy', 'edge', 'edit',
  'educate', 'effort', 'egg', 'eight', 'either', 'elbow', 'elder', 'electric', 'elegant', 'element', 'elephant', 'elevator',
  'elite', 'else', 'embark', 'embody', 'embrace', 'emerge', 'emotion', 'employ', 'empower', 'empty', 'enable', 'enact',
  'end', 'endless', 'endorse', 'enemy', 'energy', 'enforce', 'engage', 'engine', 'enhance', 'enjoy', 'enlist', 'enough',
  'enrich', 'enroll', 'ensure', 'enter', 'entire', 'entry', 'envelope', 'episode', 'equal', 'equip', 'era', 'erase',
  'erode', 'erosion', 'error', 'erupt', 'escape', 'essay', 'essence', 'estate', 'eternal', 'ethics', 'evidence', 'evil',
  'evoke', 'evolve', 'exact', 'example', 'excess', 'exchange', 'excite', 'exclude', 'excuse', 'execute', 'exercise', 'exhaust',
  'exhibit', 'exile', 'exist', 'exit', 'exotic', 'expand', 'expect', 'expire', 'explain', 'expose', 'express', 'extend',
  'extra', 'eye', 'eyebrow', 'fabric', 'face', 'faculty', 'fade', 'faint', 'faith', 'fall', 'false', 'fame',
  'family', 'famous', 'fan', 'fancy', 'fantasy', 'farm', 'fashion', 'fat', 'fatal', 'father', 'fatigue', 'fault',
  'favorite', 'feature', 'february', 'federal', 'fee', 'feed', 'feel', 'female', 'fence', 'festival', 'fetch', 'fever',
  'few', 'fiber', 'fiction', 'field', 'figure', 'file', 'film', 'filter', 'final', 'find', 'fine', 'finger',
  'finish', 'fire', 'firm', 'first', 'fiscal', 'fish', 'fit', 'fitness', 'fix', 'flag', 'flame', 'flash',
  'flat', 'flavor', 'flee', 'flight', 'flip', 'float', 'flock', 'floor', 'flower', 'fluid', 'flush', 'fly',
  'foam', 'focus', 'fog', 'foil', 'fold', 'follow', 'food', 'foot', 'force', 'forest', 'forget', 'fork',
  'fortune', 'forum', 'forward', 'fossil', 'foster', 'found', 'fox', 'fragile', 'frame', 'frequent', 'fresh', 'friend',
  'fringe', 'frog', 'front', 'frost', 'frown', 'frozen', 'fruit', 'fuel', 'fun', 'funny', 'furnace', 'fury',
  'future', 'gadget', 'gain', 'galaxy', 'gallery', 'game', 'gap', 'garage', 'garbage', 'garden', 'garlic', 'garment',
  'gas', 'gasp', 'gate', 'gather', 'gauge', 'gaze', 'general', 'genius', 'genre', 'gentle', 'genuine', 'gesture',
  'ghost', 'giant', 'gift', 'giggle', 'ginger', 'giraffe', 'girl', 'give', 'glad', 'glance', 'glare', 'glass',
  'glide', 'glimpse', 'globe', 'gloom', 'glory', 'glove', 'glow', 'glue', 'goat', 'goddess', 'gold', 'good',
  'goose', 'gorilla', 'gospel', 'gossip', 'govern', 'gown', 'grab', 'grace', 'grain', 'grant', 'grape', 'grass',
  'gravity', 'great', 'green', 'grid', 'grief', 'grit', 'grocery', 'group', 'grow', 'grunt', 'guard', 'guess',
  'guide', 'guilt', 'guitar', 'gun', 'gym', 'habit', 'hair', 'half', 'hammer', 'hamster', 'hand', 'happy',
  'harbor', 'hard', 'harsh', 'harvest', 'hat', 'have', 'hawk', 'hazard', 'head', 'health', 'heart', 'heavy',
  'hedgehog', 'height', 'hello', 'helmet', 'help', 'hen', 'hero', 'hidden', 'high', 'hill', 'hint', 'hip',
  'hire', 'history', 'hobby', 'hockey', 'hold', 'hole', 'holiday', 'hollow', 'home', 'honey', 'hood', 'hope',
  'horn', 'horror', 'horse', 'hospital', 'host', 'hotel', 'hour', 'hover', 'hub', 'huge', 'human', 'humble',
  'humor', 'hundred', 'hungry', 'hunt', 'hurdle', 'hurry', 'hurt', 'husband', 'hybrid', 'ice', 'icon', 'idea',
  'identify', 'idle', 'ignore', 'ill', 'illegal', 'illness', 'image', 'imitate', 'immense', 'immune', 'impact', 'impose',
  'improve', 'impulse', 'inch', 'include', 'income', 'increase', 'index', 'indicate', 'indoor', 'industry', 'infant', 'inflict',
  'inform', 'inhale', 'inherit', 'initial', 'inject', 'injury', 'inmate', 'inner', 'innocent', 'input', 'inquiry', 'insane',
  'insect', 'inside', 'inspire', 'install', 'intact', 'interest', 'into', 'invest', 'invite', 'involve', 'iron', 'island',
  'isolate', 'issue', 'item', 'ivory', 'jacket', 'jaguar', 'jar', 'jazz', 'jealous', 'jeans', 'jelly', 'jewel',
  'job', 'join', 'joke', 'journey', 'joy', 'judge', 'juice', 'jump', 'jungle', 'junior', 'junk', 'just',
  'kangaroo', 'keen', 'keep', 'ketchup', 'key', 'kick', 'kid', 'kidney', 'kind', 'kingdom', 'kiss', 'kit',
  'kitchen', 'kite', 'kitten', 'kiwi', 'knee', 'knife', 'knock', 'know', 'lab', 'label', 'labor', 'ladder',
  'lady', 'lake', 'lamp', 'language', 'laptop', 'large', 'later', 'latin', 'laugh', 'laundry', 'lava', 'law',
  'lawn', 'lawsuit', 'layer', 'lazy', 'leader', 'leaf', 'learn', 'leave', 'lecture', 'left', 'leg', 'legal',
  'legend', 'leisure', 'lemon', 'lend', 'length', 'lens', 'leopard', 'lesson', 'letter', 'level', 'liar', 'liberty',
  'library', 'license', 'life', 'lift', 'light', 'like', 'limb', 'limit', 'link', 'lion', 'liquid', 'list',
  'little', 'live', 'lizard', 'load', 'loan', 'lobster', 'local', 'lock', 'logic', 'lonely', 'long', 'loop',
  'lottery', 'loud', 'lounge', 'love', 'loyal', 'lucky', 'luggage', 'lumber', 'lunar', 'lunch', 'luxury', 'lyrics',
  'machine', 'mad', 'magic', 'magnet', 'maid', 'mail', 'main', 'major', 'make', 'mammal', 'man', 'manage',
  'mandate', 'mango', 'mansion', 'manual', 'maple', 'marble', 'march', 'margin', 'marine', 'market', 'marriage', 'mask',
  'mass', 'master', 'match', 'material', 'math', 'matrix', 'matter', 'maximum', 'maze', 'meadow', 'mean', 'measure',
  'meat', 'mechanic', 'medal', 'media', 'melody', 'melt', 'member', 'memory', 'mention', 'menu', 'mercy', 'merge',
  'merit', 'merry', 'mesh', 'message', 'metal', 'method', 'middle', 'midnight', 'milk', 'million', 'mimic', 'mind',
  'minimum', 'minor', 'minute', 'miracle', 'mirror', 'misery', 'miss', 'mistake', 'mix', 'mixed', 'mixture', 'mobile',
  'model', 'modify', 'mom', 'moment', 'monitor', 'monkey', 'monster', 'month', 'moon', 'moral', 'more', 'morning',
  'mosquito', 'mother', 'motion', 'motor', 'mountain', 'mouse', 'move', 'movie', 'much', 'muffin', 'mule', 'multiply',
  'muscle', 'museum', 'mushroom', 'music', 'must', 'mutual', 'myself', 'mystery', 'myth', 'naive', 'name', 'napkin',
  'narrow', 'nasty', 'nation', 'nature', 'near', 'neck', 'need', 'negative', 'neglect', 'neither', 'nephew', 'nerve',
  'nest', 'net', 'network', 'neutral', 'never', 'news', 'next', 'nice', 'night', 'noble', 'noise', 'nominee',
  'noodle', 'normal', 'north', 'nose', 'notable', 'note', 'nothing', 'notice', 'novel', 'now', 'nuclear', 'number',
  'nurse', 'nut', 'oak', 'obey', 'object', 'oblige', 'obscure', 'observe', 'obtain', 'obvious', 'occur', 'ocean',
  'october', 'odor', 'off', 'offer', 'office', 'often', 'oil', 'okay', 'old', 'olive', 'olympic', 'omit',
  'once', 'one', 'onion', 'online', 'only', 'open', 'opera', 'opinion', 'oppose', 'option', 'orange', 'orbit',
  'orchard', 'order', 'ordinary', 'organ', 'orient', 'original', 'orphan', 'ostrich', 'other', 'outdoor', 'outer', 'output',
  'outside', 'oval', 'oven', 'over', 'own', 'owner', 'oxygen', 'oyster', 'ozone', 'pact', 'paddle', 'page',
  'pair', 'palace', 'palm', 'panda', 'panel', 'panic', 'panther', 'paper', 'parade', 'parent', 'park', 'parrot',
  'party', 'pass', 'patch', 'path', 'patient', 'patrol', 'pattern', 'pause', 'pave', 'payment', 'peace', 'peanut',
  'pear', 'peasant', 'pelican', 'pen', 'penalty', 'pencil', 'people', 'pepper', 'perfect', 'permit', 'person', 'pet',
  'phone', 'photo', 'phrase', 'physical', 'piano', 'picnic', 'picture', 'piece', 'pig', 'pigeon', 'pill', 'pilot',
  'pink', 'pioneer', 'pipe', 'pistol', 'pitch', 'pizza', 'place', 'planet', 'plastic', 'plate', 'play', 'please',
  'pledge', 'pluck', 'plug', 'plunge', 'poem', 'poet', 'point', 'polar', 'pole', 'police', 'pond', 'pony',
  'pool', 'popular', 'portion', 'position', 'possible', 'post', 'potato', 'pottery', 'poverty', 'powder', 'power', 'practice',
  'praise', 'predict', 'prefer', 'prepare', 'present', 'pretty', 'prevent', 'price', 'pride', 'primary', 'print', 'priority',
  'prison', 'private', 'prize', 'problem', 'process', 'produce', 'profit', 'program', 'project', 'promote', 'proof', 'property',
  'prosper', 'protect', 'proud', 'provide', 'public', 'pudding', 'pull', 'pulp', 'pulse', 'pumpkin', 'punch', 'pupil',
  'puppy', 'purchase', 'purity', 'purpose', 'purse', 'push', 'put', 'puzzle', 'pyramid', 'quality', 'quantum', 'quarter',
  'question', 'quick', 'quit', 'quiz', 'quote', 'rabbit', 'raccoon', 'race', 'rack', 'radar', 'radio', 'rail',
  'rain', 'raise', 'rally', 'ramp', 'ranch', 'random', 'range', 'rapid', 'rare', 'rate', 'rather', 'raven',
  'raw', 'razor', 'ready', 'real', 'reason', 'rebel', 'rebuild', 'recall', 'receive', 'recipe', 'record', 'recycle',
  'reduce', 'reflect', 'reform', 'refuse', 'region', 'regret', 'regular', 'reject', 'relax', 'release', 'relief', 'rely',
  'remain', 'remember', 'remind', 'remove', 'render', 'renew', 'rent', 'reopen', 'repair', 'repeat', 'replace', 'report',
  'require', 'rescue', 'resemble', 'resist', 'resource', 'response', 'result', 'retire', 'retreat', 'return', 'reunion', 'reveal',
  'review', 'reward', 'rhythm', 'rib', 'ribbon', 'rice', 'rich', 'ride', 'ridge', 'rifle', 'right', 'rigid',
  'ring', 'riot', 'ripple', 'risk', 'ritual', 'rival', 'river', 'road', 'roast', 'robot', 'robust', 'rocket',
  'romance', 'roof', 'rookie', 'room', 'rose', 'rotate', 'rough', 'round', 'route', 'royal', 'rubber', 'rude',
  'rug', 'rule', 'run', 'runway', 'rural', 'sad', 'saddle', 'sadness', 'safe', 'sail', 'salad', 'salmon',
  'salon', 'salt', 'salute', 'same', 'sample', 'sand', 'satisfy', 'satoshi', 'sauce', 'sausage', 'save', 'say',
  'scale', 'scan', 'scare', 'scatter', 'scene', 'scheme', 'school', 'science', 'scissors', 'scorpion', 'scout', 'scrap',
  'screen', 'script', 'scrub', 'sea', 'search', 'season', 'seat', 'second', 'secret', 'section', 'security', 'seed',
  'seek', 'segment', 'select', 'sell', 'seminar', 'senior', 'sense', 'sentence', 'series', 'service', 'session', 'settle',
  'setup', 'seven', 'shadow', 'shaft', 'shallow', 'share', 'shed', 'shell', 'sheriff', 'shield', 'shift', 'shine',
  'ship', 'shiver', 'shock', 'shoe', 'shoot', 'shop', 'short', 'shoulder', 'shove', 'shrimp', 'shrug', 'shuffle',
  'shy', 'sibling', 'sick', 'side', 'siege', 'sight', 'sign', 'silent', 'silk', 'silly', 'silver', 'similar',
  'simple', 'since', 'sing', 'siren', 'sister', 'situate', 'six', 'size', 'skate', 'sketch', 'ski', 'skill',
  'skin', 'skirt', 'skull', 'slab', 'slam', 'sleep', 'slender', 'slice', 'slide', 'slight', 'slim', 'slogan',
  'slot', 'slow', 'slush', 'small', 'smart', 'smile', 'smoke', 'smooth', 'snack', 'snake', 'snap', 'sniff',
  'snow', 'soap', 'soccer', 'social', 'sock', 'soda', 'soft', 'solar', 'soldier', 'solid', 'solution', 'solve',
  'someone', 'song', 'soon', 'sorry', 'sort', 'soul', 'sound', 'soup', 'source', 'south', 'space', 'spare',
  'spatial', 'spawn', 'speak', 'special', 'speed', 'spell', 'spend', 'sphere', 'spice', 'spider', 'spike', 'spin',
  'spirit', 'split', 'spoil', 'sponsor', 'spoon', 'sport', 'spot', 'spray', 'spread', 'spring', 'spy', 'square',
  'squeeze', 'squirrel', 'stable', 'stadium', 'staff', 'stage', 'stairs', 'stamp', 'stand', 'start', 'state', 'stay',
  'steak', 'steel', 'stem', 'step', 'stereo', 'stick', 'still', 'sting', 'stock', 'stomach', 'stone', 'stool',
  'story', 'stove', 'strategy', 'street', 'strike', 'strong', 'struggle', 'student', 'stuff', 'stumble', 'style', 'subject',
  'submit', 'subway', 'success', 'such', 'sudden', 'suffer', 'sugar', 'suggest', 'suit', 'summer', 'sun', 'sunny',
  'sunset', 'super', 'supply', 'supreme', 'sure', 'surface', 'surge', 'surprise', 'surround', 'survey', 'suspect', 'sustain',
  'swallow', 'swamp', 'swap', 'swarm', 'swear', 'sweet', 'swift', 'swim', 'swing', 'switch', 'sword', 'symbol',
  'symptom', 'syrup', 'system', 'table', 'tackle', 'tag', 'tail', 'talent', 'talk', 'tank', 'tape', 'target',
  'task', 'taste', 'tattoo', 'taxi', 'teach', 'team', 'tell', 'ten', 'tenant', 'tennis', 'tent', 'term',
  'test', 'text', 'thank', 'that', 'theme', 'then', 'theory', 'there', 'they', 'thing', 'this', 'thought',
  'three', 'thrive', 'throw', 'thumb', 'thunder', 'ticket', 'tide', 'tiger', 'tilt', 'timber', 'time', 'tiny',
  'tip', 'tired', 'tissue', 'title', 'toast', 'tobacco', 'today', 'toddler', 'toe', 'together', 'toilet', 'token',
  'tomato', 'tomorrow', 'tone', 'tongue', 'tonight', 'tool', 'tooth', 'top', 'topic', 'topple', 'torch', 'tornado',
  'tortoise', 'toss', 'total', 'tourist', 'toward', 'tower', 'town', 'toy', 'track', 'trade', 'traffic', 'tragic',
  'train', 'transfer', 'trap', 'trash', 'travel', 'tray', 'treat', 'tree', 'trend', 'trial', 'tribe', 'trick',
  'trigger', 'trim', 'trip', 'trophy', 'trouble', 'truck', 'true', 'truly', 'trumpet', 'trust', 'truth', 'try',
  'tube', 'tuition', 'tumble', 'tuna', 'tunnel', 'turkey', 'turn', 'turtle', 'twelve', 'twenty', 'twice', 'twin',
  'twist', 'two', 'type', 'typical', 'ugly', 'umbrella', 'unable', 'unaware', 'uncle', 'uncover', 'under', 'undo',
  'unfair', 'unfold', 'unhappy', 'uniform', 'unique', 'unit', 'universe', 'unknown', 'unlock', 'until', 'unusual', 'unveil',
  'update', 'upgrade', 'uphold', 'upon', 'upper', 'upset', 'urban', 'urge', 'usage', 'use', 'used', 'useful',
  'useless', 'usual', 'utility', 'vacant', 'vacuum', 'vague', 'valid', 'valley', 'valve', 'van', 'vanish', 'vapor',
  'various', 'vast', 'vault', 'vehicle', 'velvet', 'vendor', 'venture', 'venue', 'verb', 'verify', 'version', 'very',
  'vessel', 'veteran', 'viable', 'vibrant', 'vicious', 'victory', 'video', 'view', 'village', 'vintage', 'violin', 'virtual',
  'virus', 'visa', 'visit', 'visual', 'vital', 'vivid', 'vocal', 'voice', 'void', 'volcano', 'volume', 'vote',
  'voyage', 'wage', 'wagon', 'wait', 'walk', 'wall', 'walnut', 'want', 'warfare', 'warm', 'warrior', 'wash',
  'wasp', 'waste', 'water', 'wave', 'way', 'wealth', 'weapon', 'wear', 'weasel', 'weather', 'web', 'wedding',
  'weekend', 'weird', 'welcome', 'west', 'wet', 'whale', 'what', 'wheat', 'wheel', 'when', 'where', 'whip',
  'whisper', 'wide', 'width', 'wife', 'wild', 'will', 'win', 'window', 'wine', 'wing', 'wink', 'winner',
  'winter', 'wire', 'wisdom', 'wise', 'wish', 'witness', 'wolf', 'woman', 'wonder', 'wood', 'wool', 'word',
  'work', 'world', 'worry', 'worth', 'wrap', 'wreck', 'wrestle', 'wrist', 'write', 'wrong', 'yard', 'year',
  'yellow', 'you', 'young', 'youth', 'zebra', 'zero', 'zone', 'zoo',
])

/**
 * Validates a candidate SEED_PHRASE — mirrors REFERENCE_dlp.js _validSeedPhrase.
 * Gate 1: exactly N words. Gate 2: each word 3-8 chars. Gate 3: each word in BIP-39.
 */
function validSeedPhrase(m: string, expectedCount: number): boolean {
  const words = m.trim().split(/\s+/)
  if (words.length !== expectedCount) return false
  return words.every((w) => w.length >= 3 && w.length <= 8 && BIP39_SET.has(w))
}

// ── Canonical pattern registry ──────────────────────────────────────────────
// Mirrors REFERENCE_dlp.js _DLP_PATTERNS in DEFINITION ORDER (precedence).
// freeTier/basic flags match the shipped extension; gov_cui is Pro (freeTier:false).
// Each provider gets its own type so placeholders are self-documenting.

export const THREAT_PATTERNS: Pattern[] = [

  // ── Connection-string credentials (scheme://user:PASSWORD@host) ─────────
  {
    type: 'CONN_STRING', group: 'devsec', freeTier: true, basic: true,
    regex: /(?<=\b[a-z][a-z0-9+.\-]*:\/\/[^:/\s@]+:)[^\s]+?(?=@[a-zA-Z0-9.\-]+(?::\d+)?(?:[/\s]|$))/gi,
  },

  // ── IPv4 ────────────────────────────────────────────────────────────────
  {
    type: 'IP', group: 'devsec', freeTier: true, basic: true,
    regex: /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
    validate: validIpv4,
  },

  // ── Named API Keys (Free) ───────────────────────────────────────────────
  {
    type: 'OPENAI_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bsk-proj-[a-zA-Z0-9_-]{20,}\b/gi,
  },
  {
    type: 'OPENAI_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bsk-(?!proj-|ant-)[a-zA-Z0-9_-]{16,}\b/gi,
    validate: (m) => !isFalsePositiveApiMatch(m),
  },
  {
    type: 'ANTHROPIC_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bsk-ant-[a-zA-Z0-9_-]{10,}\b/gi,
  },
  {
    type: 'AWS_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    type: 'AWS_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bASIA[0-9A-Z]{16}\b/g,
  },
  {
    type: 'AWS_SECRET', group: 'devsec', freeTier: true, basic: true,
    regex: /(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|SecretAccessKey)\s*[=:"'\s]+["']?([A-Za-z0-9/+=]{40})["']?/g,
    validate: (m) => !/^[0-9a-f]{40}$/.test(m) && !isDegenerateBase64Like(m),
  },
  {
    type: 'AWS_SECRET', group: 'devsec', freeTier: true, basic: true,
    regex: /(?<![A-Za-z0-9/+])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g,
    validate: (m) => !/^[0-9a-fA-F]{40}$/.test(m) && !isDegenerateBase64Like(m),
  },
  {
    type: 'GITHUB_PAT', group: 'devsec', freeTier: true, basic: true,
    regex: /\bghp_[a-zA-Z0-9]{20,}\b/g,
  },
  {
    type: 'GITHUB_PAT_FG', group: 'devsec', freeTier: true, basic: true,
    regex: /\bgithub_pat_[a-zA-Z0-9_]{20,}\b/g,
  },
  {
    type: 'GITHUB_OAUTH', group: 'devsec', freeTier: true, basic: true,
    regex: /\bgh[osux]_[a-zA-Z0-9]{20,}\b/g,
  },
  {
    type: 'SLACK_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bxox[bap]-[a-zA-Z0-9-]{10,}\b/gi,
  },
  {
    type: 'SLACK_WEBHOOK', group: 'devsec', freeTier: true, basic: true,
    regex: /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+/g,
  },
  // Google OAuth (client id / secret / refresh token)
  {
    type: 'GOOGLE_OAUTH', group: 'devsec', freeTier: true, basic: true,
    regex: /\b\d{6,}-[a-z0-9]+\.apps\.googleusercontent\.com\b/gi,
  },
  {
    type: 'GOOGLE_OAUTH', group: 'devsec', freeTier: true, basic: true,
    regex: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    type: 'GOOGLE_OAUTH', group: 'devsec', freeTier: true, basic: true,
    regex: /\b1\/\/[A-Za-z0-9_\-]{10,}\b/g,
  },
  {
    type: 'STRIPE_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bsk_(?:live|test)_[a-zA-Z0-9]{24,}\b/g,
  },
  {
    type: 'STRIPE_PK', group: 'devsec', freeTier: true, basic: true,
    regex: /\bpk_(?:live|test)_[a-zA-Z0-9]{24,}\b/g,
  },
  {
    type: 'BEARER', group: 'devsec', freeTier: true, basic: true,
    regex: /\bbearer\s+[a-zA-Z0-9._~+/=-]{16,}\b/gi,
    validate: (m) => !isFalsePositiveApiMatch(m),
  },
  {
    type: 'DOCKER_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bdckr_pat_[a-zA-Z0-9_-]{20,}\b/g,
  },
  {
    type: 'NPM_TOKEN', group: 'devsec', freeTier: true, basic: true,
    regex: /\bnpm_[a-zA-Z0-9]{36,}\b/g,
  },
  // TWILIO_KEY — widened to REFERENCE_dlp.js form (alnum, 32+), was [a-f0-9]{32}
  {
    type: 'TWILIO_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bSK[a-zA-Z0-9]{32,}\b/g,
  },
  // SENDGRID_KEY — widened to REFERENCE_dlp.js form
  {
    type: 'SENDGRID_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bSG\.[a-zA-Z0-9_-]{14,}\.[a-zA-Z0-9_-]{22,}\b/g,
  },
  {
    type: 'API_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bpk-[a-zA-Z0-9_-]{16,}\b/gi,
    validate: (m) => !isFalsePositiveApiMatch(m),
  },
  // MAC address (Pro devsec — not basic)
  {
    type: 'MAC_ADDRESS', group: 'devsec', freeTier: false, basic: false,
    regex: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
  },

  // ── Crypto — Free tier ──────────────────────────────────────────────────
  {
    type: 'BTC_ADDRESS', group: 'devsec', freeTier: true, basic: true,
    regex: /\b1[a-km-zA-HJ-NP-Z1-9]{25,34}\b/g,
  },
  {
    type: 'BTC_ADDRESS', group: 'devsec', freeTier: true, basic: true,
    regex: /\b3[a-km-zA-HJ-NP-Z1-9]{25,34}\b/g,
  },
  {
    type: 'BTC_ADDRESS', group: 'devsec', freeTier: true, basic: true,
    regex: /\bbc1[a-z0-9]{6,87}\b/gi,
  },
  {
    type: 'ETH_ADDRESS', group: 'devsec', freeTier: true, basic: true,
    regex: /\b0x[a-fA-F0-9]{40}\b/g,
  },
  // CRYPTO_KEY bare 64-hex (Pro) — context-aware hash-context gate (SR). Uses
  // the WIDENED validate signature (match, offset, fullText).
  {
    type: 'CRYPTO_KEY', group: 'devsec', freeTier: false, basic: false,
    regex: /\b[a-fA-F0-9]{64}\b/g,
    validate: (match, _offset, fullText) => {
      const pos = typeof fullText === 'string' ? fullText.indexOf(match) : -1
      const surrounding = pos >= 0
        ? fullText!.slice(Math.max(0, pos - 60), pos + match.length + 70).toLowerCase()
        : ''
      const hashCtx = /sha[-_]?256|sha[-_]?512|checksum|hash|digest|file.?hash|image.?hash|verif/.test(surrounding)
      const secretCtx = /private.?key|secret|wallet|eth.?private|ethereum.?private|seed|mnemonic|crypto.?key/.test(surrounding)
      if (hashCtx && !secretCtx) return false
      return true
    },
  },
  {
    type: 'CRYPTO_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g,
  },
  {
    type: 'GEMINI_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  },
  {
    type: 'SOL_ADDRESS', group: 'devsec', freeTier: false, basic: false,
    regex: /\b[1-9A-HJ-NP-Za-km-z]{44}\b/g,
  },
  {
    type: 'ETH_PRIVATE_KEY', group: 'devsec', freeTier: false, basic: false,
    regex: /\b0x[a-fA-F0-9]{64}\b/g,
  },
  {
    type: 'SEED_PHRASE', group: 'devsec', freeTier: true, basic: true,
    regex: /\b([a-z]{3,8}\s){11}[a-z]{3,8}\b/g,
    validate: (m) => validSeedPhrase(m, 12),
  },
  {
    type: 'SEED_PHRASE', group: 'devsec', freeTier: true, basic: true,
    regex: /\b([a-z]{3,8}\s){23}[a-z]{3,8}\b/g,
    validate: (m) => validSeedPhrase(m, 24),
  },
  {
    type: 'PEM_KEY', group: 'devsec', freeTier: true, basic: true,
    regex: /-----BEGIN\s(?:RSA\s|EC\s|OPENSSH\s)?PRIVATE KEY-----/g,
  },
  {
    type: 'ENV_VALUE', group: 'devsec', freeTier: true, basic: true,
    regex: /(?<=^[A-Z][A-Z0-9_]*=)(?!sk-proj-|sk-ant-|AKIA|ASIA|ghp_|github_pat_|gh[osux]_|xox[bap]-|AIza|sk_live_|sk_test_|pk_live_|pk_test_|dckr_pat_|npm_|SG\.|SK[0-9a-zA-Z]).+$/gm,
    validate: (m) => {
      const v = m.trim()
      if (/^sk-proj-[a-zA-Z0-9_-]{20,}$/i.test(v)) return false
      if (/^sk-ant-[a-zA-Z0-9_-]{10,}$/i.test(v)) return false
      if (/^AKIA[0-9A-Z]{16}$/.test(v)) return false
      if (/^ASIA[0-9A-Z]{16}$/.test(v)) return false
      if (/^ghp_[a-zA-Z0-9]{20,}$/.test(v)) return false
      if (/^github_pat_[a-zA-Z0-9_]{20,}$/.test(v)) return false
      if (/^gh[osux]_[a-zA-Z0-9]{20,}$/.test(v)) return false
      if (/^xox[bap]-[a-zA-Z0-9-]{10,}$/i.test(v)) return false
      if (/^AIza[0-9A-Za-z\-_]{35}$/.test(v)) return false
      if (/^sk_(?:live|test)_[a-zA-Z0-9]{24,}$/.test(v)) return false
      if (/^pk_(?:live|test)_[a-zA-Z0-9]{24,}$/.test(v)) return false
      if (/^dckr_pat_[a-zA-Z0-9_-]{20,}$/.test(v)) return false
      if (/^npm_[a-zA-Z0-9]{36,}$/.test(v)) return false
      if (/^SK[a-zA-Z0-9]{32,}$/.test(v)) return false
      if (/^bearer\s+/i.test(v)) return false
      return true
    },
  },

  // ── FinTech / PII ──────────────────────────────────────────────────────
  {
    type: 'CREDIT_CARD', group: 'fintech', freeTier: false, basic: false,
    regex: /\b(?:\d{4}[-\s]?){3}\d{3,4}\b/g,
    validate: validCreditCard,
  },
  {
    type: 'US_SSN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    type: 'EU_IBAN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[A-Z]{2}\d{2} ?(?:[A-Z0-9]{4} ?){2,7}[A-Z0-9]{1,4}\b/gi,
    validate: ibanValid,
  },
  {
    type: 'EMAIL', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    validate: (m) => !/\.(png|jpg|jpeg|gif|svg|webp|css|js|json|html?)$/i.test(m),
  },
  {
    type: 'UK_NINO', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[A-Z]{2}\d{6}[A-Z]\b/g,
  },
  // Nigeria — context-aware (lookbehind preserves label)
  {
    type: 'NG_BVN', group: 'fintech', freeTier: false, basic: false,
    regex: /(?<=\b(?:BVN|Bank[\s-]?Verification(?:[\s-]?(?:Number|No|#))?)\s*[:#-]?\s*)\d{11}\b/gi,
  },
  {
    type: 'NG_NIN', group: 'fintech', freeTier: false, basic: false,
    regex: /(?<=\b(?:NIN|National[\s-]?(?:Identification|Identity|ID)(?:[\s-]?(?:Number|No|#))?)\s*[:#-]?\s*)\d{11}\b/gi,
  },
  // DoD ID / EDIPI — 10-digit with label context (must precede NG_BANK to claim first)
  {
    type: 'DOD_ID', group: 'gov_cui', freeTier: false, basic: false,
    regex: /(?<=\b(?:DoD\s*ID|EDIPI|CAC\s*(?:ID|Number)?|DoD\s*(?:ID\s*)?(?:Number|No|#))\s*[:#-]?\s*)\d{10}\b/gi,
  },
  {
    type: 'NG_BANK', group: 'fintech', freeTier: false, basic: false,
    regex: /\b\d{10}\b/g,
  },
  {
    type: 'NG_PHONE', group: 'fintech', freeTier: false, basic: false,
    regex: /\b0[789][01]\d{8}\b/g,
  },
  {
    type: 'NG_NIN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b(?!0[789][01]\d{8})\d{11}\b/g,
  },
  // Canada
  {
    type: 'CA_SIN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[1-79]\d{2}-\d{3}-\d{3}\b/g,
  },
  // India
  {
    type: 'IN_AADHAAR', group: 'fintech', freeTier: false, basic: false,
    regex: /(?<!-)\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b(?!-[0-9a-fA-F])/g,
    validate: verhoeffValid,
  },
  {
    type: 'IN_PAN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
  },
  // South Africa
  {
    type: 'ZA_ID', group: 'fintech', freeTier: false, basic: false,
    regex: /\b\d{13}\b/g,
    validate(m) {
      const month = parseInt(m.slice(2, 4), 10)
      const day = parseInt(m.slice(4, 6), 10)
      return month >= 1 && month <= 12 && day >= 1 && day <= 31
    },
  },
  // Australia
  {
    type: 'AU_TFN', group: 'fintech', freeTier: false, basic: false,
    regex: /\b\d{3}[\s-]?\d{3}[\s-]?\d{2,3}\b/g,
    validate: tfnValid,
  },
  // Brazil
  {
    type: 'BR_CPF', group: 'fintech', freeTier: false, basic: false,
    regex: /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g,
    validate: cpfValid,
  },
  // Singapore
  {
    type: 'SG_NRIC', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[STFG]\d{7}[A-Z]\b/g,
  },
  // Germany
  {
    type: 'DE_TAX_ID', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[1-9]\d{10}\b/g,
  },
  // US Green Card
  {
    type: 'US_GREEN_CARD', group: 'fintech', freeTier: false, basic: false,
    regex: /\b[A-Z]{2,3}\d{9,10}\b/g,
    validate(m) {
      const upper = m.toUpperCase()
      const prefixes = ['LIN', 'EAC', 'WAC', 'SRC', 'MSC', 'IOE']
      if (prefixes.some((p) => upper.startsWith(p))) return true
      if (/^A\d{8,9}$/.test(upper)) return true
      if (/^[A-Z]{3}\d{10}$/.test(upper)) return true
      return false
    },
  },

  // ── Corporate identity ───────────────────────────────────────────────────
  {
    type: 'DUNS', group: 'corporate', freeTier: false, basic: false,
    regex: /(?:D[-\s]?U[-\s]?N[-\s]?S|D&B|Dun\s*&\s*Bradstreet)[^0-9]{0,50}(\d{2}-\d{3}-\d{4}|\d{9})/gi,
  },
  {
    type: 'EIN', group: 'corporate', freeTier: false, basic: false,
    regex: /\b(?:EIN|Tax\s*ID|Federal\s*Tax\s*ID)[^0-9]{0,20}(\d{2}-\d{7})\b/gi,
  },
  {
    type: 'VAT_EU', group: 'corporate', freeTier: false, basic: false,
    regex: /\b(ATU\d{8}|BE0\d{9}|BG\d{9,10}|CY\d{8}L|CZ\d{8,10}|DE\d{9}|DK\d{8}|EE\d{9}|EL\d{9}|ES[A-Z0-9]\d{7}[A-Z0-9]|FI\d{8}|FR[A-Z0-9]{2}\d{9}|HR\d{11}|HU\d{8}|IE\d{7}[A-Z]{1,2}|IT\d{11}|LT\d{9,12}|LU\d{8}|LV\d{11}|MT\d{8}|NL\d{9}B\d{2}|PL\d{10}|PT\d{9}|RO\d{2,10}|SE\d{12}|SI\d{8}|SK\d{10})\b/g,
  },
  {
    type: 'GB_VAT', group: 'corporate', freeTier: false, basic: false,
    regex: /\bGB ?\d{3} ?\d{4} ?\d{2}(?: ?\d{3})?\b/gi,
    validate: vatGbValid,
  },

  // ── Mission & Civic Shield ──────────────────────────────────────────────
  {
    type: 'GPS_COORDS', group: 'civic', freeTier: false, basic: false,
    regex: /\b(-?(?:[1-8]?\d(?:\.\d+)?|90(?:\.0+)?)),\s*(-?(?:1[0-7]\d(?:\.\d+)?|(?:[1-9]?\d(?:\.\d+)?)|180(?:\.0+)?))\b/g,
  },
  {
    type: 'UNHCR_ID', group: 'civic', freeTier: false, basic: false,
    regex: /\b(?:UNHCR[-\s]?(?:ID|Reg(?:istration)?)?[-\s#:]*)?([A-Z]{3}-\d{2}-\d{6,8}C?\d?)\b/gi,
  },
  {
    type: 'DONOR_ID', group: 'civic', freeTier: false, basic: false,
    regex: /\b(?:Donor|Beneficiary|Bene|Case|Client|Member|Ref)[-\s]?(?:ID|No|#|Number|Code)[-\s:]*([A-Z0-9]{4,16})\b/gi,
  },

  // ── Gov / CUI Shield (Pro) ───────────────────────────────────────────────
  // CUI full phrase: CONTROLLED UNCLASSIFIED INFORMATION
  {
    type: 'CUI_MARKING', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bCONTROLLED\s+UNCLASSIFIED\s+INFORMATION\b/gi,
  },
  // CUI classification banner: CUI//SP-CTI//FEDCON
  {
    type: 'CUI_BANNER', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bCUI(?:\/\/[A-Z0-9][A-Z0-9-]*)+/g,
  },
  // DoD PIID contract number — WIDENED form (catches W91QUZ-style DoDAACs)
  {
    type: 'DOD_CONTRACT', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\b[A-Z][A-Z0-9]{5}-[0-9]{2}-[A-Z]-[0-9]{4,7}\b/g,
  },
  // CAGE Code
  {
    type: 'CAGE_CODE', group: 'gov_cui', freeTier: false, basic: false,
    regex: /(?:CAGE\s*(?:Code|#|Number)?)\s*[:#-]?\s*[A-Z0-9]{5}\b/gi,
  },
  // SAM.gov Unique Entity Identifier
  {
    type: 'SAM_UEI', group: 'gov_cui', freeTier: false, basic: false,
    regex: /(?:UEI|Unique\s+Entity\s+(?:Identifier|ID)?)\s*[:#-]?\s*[A-Z0-9]{12}\b/gi,
  },
  // Distribution Statement (A–F)
  {
    type: 'DIST_STMT', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bDistribution\s+Statement\s+[A-F]\b\.?/gi,
  },
  // FOUO — For Official Use Only
  {
    type: 'FOUO', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bFOUO\b|\bFOR\s+OFFICIAL\s+USE\s+ONLY\b/gi,
  },
  // Distribution control markings
  {
    type: 'DIST_CTRL', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\b(?:NOFORN|LIMDIS|ORCON|PROPIN)\b/gi,
  },
  // Releasability marking: REL TO USA, GBR / REL TO FVEY
  {
    type: 'REL_TO', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bREL\s+TO\s+[A-Z]{2,5}(?:[,\s]+[A-Z]{2,5})*\b/g,
  },
  // Export control: ITAR, EAR99, EAR Controlled, Export Controlled
  {
    type: 'EXPORT_CTRL', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\b(?:ITAR|EAR[\s-]?99|EAR\s+Controlled|Export\s+Controlled(?:\s+Item)?)\b/gi,
  },
  // Export Control Classification Number: ECCN 3A001
  {
    type: 'ECCN', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bECCN\s+[0-9][A-Z][0-9]{3}[a-z]?\b/gi,
  },
  // .gov / .mil email addresses
  {
    type: 'GOV_EMAIL', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:gov|mil)\b/gi,
  },
  // FedRAMP labeled form: FedRAMP Authorization ID: F1234567890
  {
    type: 'FEDRAMP_ID', group: 'gov_cui', freeTier: false, basic: false,
    regex: /(?:FedRAMP(?:\s+(?:Authorization|P-ATO|ATO|Package\s+ID|ID))?)\s*[:#-]?\s*F[0-9]{7,10}\b/gi,
  },
  // FedRAMP bare ID: FR + 8-11 digits
  {
    type: 'FEDRAMP_ID', group: 'gov_cui', freeTier: false, basic: false,
    regex: /\bFR\d{8,11}\b/g,
  },
]

// ── Exfiltration Shield ─────────────────────────────────────────────────────
// Threshold-based bulk-copy detector. Ported from REFERENCE_dlp.js
// `_checkExfiltration`. NOT a redaction group — returns a block BEFORE redaction.
// Desktop clipboard-clear / tray notification are Desktop-only and not here.

const EXFIL_SSN_THRESHOLD = 3
const EXFIL_CC_THRESHOLD = 5
const EXFIL_EMAIL_THRESHOLD = 20

const RE_EXFIL_SSN = /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g
const RE_EXFIL_CC = /\b(?:\d{4}[-\s]?){3}\d{3,4}\b/g
const RE_EXFIL_EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g

/**
 * Check whether `text` trips the Exfiltration Shield bulk-export thresholds.
 * Returns an ExfiltrationResult when tripped, or null when clear.
 * Toggleable via config.exfiltrationShield (default ON; false disables).
 * SECURITY: never logs or persists text.
 */
export function checkExfiltration(
  text: string,
  config?: Pick<SafePasteConfig, 'exfiltrationShield'>
): ExfiltrationResult | null {
  if (config && config.exfiltrationShield === false) return null
  if (!text || typeof text !== 'string') return null

  const ssnMatches = text.match(new RegExp(RE_EXFIL_SSN.source, RE_EXFIL_SSN.flags)) || []
  if (ssnMatches.length >= EXFIL_SSN_THRESHOLD) {
    return { blocked: true, errorCode: 'BULK_EXFILTRATION_RISK', matchCount: ssnMatches.length, categories: ['bulk_ssn'] }
  }

  const rawCCs = text.match(new RegExp(RE_EXFIL_CC.source, RE_EXFIL_CC.flags)) || []
  const validCCs = rawCCs.filter((m) => validCreditCard(m))
  if (validCCs.length >= EXFIL_CC_THRESHOLD) {
    return { blocked: true, errorCode: 'BULK_EXFILTRATION_RISK', matchCount: validCCs.length, categories: ['bulk_credit_card'] }
  }

  const emailMatches = text.match(new RegExp(RE_EXFIL_EMAIL.source, RE_EXFIL_EMAIL.flags)) || []
  if (emailMatches.length >= EXFIL_EMAIL_THRESHOLD) {
    return { blocked: true, errorCode: 'BULK_EXFILTRATION_RISK', matchCount: emailMatches.length, categories: ['bulk_email'] }
  }

  return null
}

// ── Input normalisation (NFKC + zero-width strip) with offset map ────────────
// Ported from REFERENCE_dlp.js `_normalizeWithMap`. Detection runs on `norm`;
// redaction targets the ORIGINAL string via `toOrig`. Never emit `norm`.

const ZW_RE = /[​‌‍﻿⁠]/

export function normalizeWithMap(s: string): { norm: string; toOrig: number[] } {
  const normChars: string[] = []
  const toOrig: number[] = []
  for (let i = 0; i < s.length; i++) {
    let ch = s[i]!
    if (ZW_RE.test(ch)) continue // zero-width: drop entirely
    if (ch === ' ') ch = ' ' // NBSP -> ASCII space
    if (ch === '‑') ch = '-' // non-breaking hyphen -> hyphen
    const nfkc = ch.normalize('NFKC')
    for (let j = 0; j < nfkc.length; j++) {
      normChars.push(nfkc[j]!)
      toOrig.push(i)
    }
  }
  return { norm: normChars.join(''), toOrig }
}

// ── Tier / introspection helpers ────────────────────────────────────────────
export const FREE_PATTERNS = THREAT_PATTERNS.filter((p) => p.freeTier)
export const PRO_PATTERNS = THREAT_PATTERNS
export const PATTERN_TYPES = [...new Set(THREAT_PATTERNS.map((p) => p.type))]
