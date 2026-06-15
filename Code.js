/**
 * MOLDSYNC PRO - Google Apps Script Backend
 * อัปเดต: มิถุนายน 2026
 * เวอร์ชัน: 4.1 — Code Review Fixes
 *
 * การเปลี่ยนแปลงจาก 4.0:
 * [FIX-1]  validateSessionToken: เพิ่มตรวจ token expiry (TTL 8 ชั่วโมง)
 * [FIX-2]  saveReport: validate sessionToken จริงก่อน write แทน trust client string
 * [FIX-3]  archiveOldData: นับ actualArchived จาก diff ก่อน/หลัง แม่นยำกว่าเดิม
 * [FIX-4]  parseDateTime: เพิ่มแปลงปี พ.ศ. → ค.ศ. (สอดคล้องกับ parseDate)
 * [FIX-5]  cleanOldSystemLog: เปลี่ยนจาก break-early → collect all old rows แล้ว
 *           delete batch เดียว รองรับ log ที่ไม่ sort เรียงลำดับ
 * [FIX-6]  getDemoUsers: เพิ่ม schema validation หลัง JSON.parse
 * [FIX-7]  calculateLaborCost: skip วันสุดท้ายถ้า endTime คือ "00:00"
 * [FIX-8]  calculateNetWorkMinutes: เพิ่ม comment ระบุว่าแต่ละ block คือ shift ไหน
 * [FIX-9]  getRepairHistory: เพิ่ม comment อธิบาย intent ของ reverse()
 */

// ================================================================
// COL mapping — Repairs Sheet
// ================================================================
const COL = {
  id:                  0,
  partName:            1,
  partNo:              2,
  customer:            3,
  date:                4,
  process:             5,
  step:                6,
  problem:             7,
  reporter:            8,
  repairDetail:        9,
  start:              10,
  end:                11,
  operator:           12,
  chief:              13,
  manager:            14,
  repairDate:         15,
  urgency:            16,
  qcApprove:          17,
  estimateRepairDate: 18,
  model:              19,
  partsCost:          20,
  laborCost:          21,
  qcFail:             22,
  qcFailReason:       23,
};

// COL mapping — Users Sheet
const UCOL = {
  username: 0,
  password: 1,
  role:     2,
  name:     3,
  email:    4,
  active:   5,
};

const TOTAL_COLS         = 24;
const MAX_HISTORY        = 500;
const MAX_DASHBOARD_ROWS = 5000;
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_SECONDS    = 300;
const TOKEN_TTL_MS       = 8 * 60 * 60 * 1000; // 8 ชั่วโมง

// ================================================================
// Input Sanitization Helper
// ================================================================
function sanitize(val, maxLen = 200) {
  return String(val === null || val === undefined ? '' : val).trim().substring(0, maxLen);
}

// ================================================================
// hashPassword
// ================================================================
function hashPassword(password) {
  const bytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(password)
  );
  return bytes.map(b => ('0' + (b & 0xFF).toString(16)).slice(-2)).join('');
}

function isHashed(str) {
  return /^[a-f0-9]{64}$/i.test(str);
}

// ================================================================
// computeHmac — ใช้สำหรับ sign/verify session token
// ================================================================
function computeHmac(message, secret) {
  const bytes = Utilities.computeHmacSha256Signature(message, secret);
  return bytes.map(b => ('0' + (b & 0xFF).toString(16)).slice(-2)).join('');
}

// ================================================================
// getSessionSecret — throw ถ้าไม่ได้ตั้งค่า
// ================================================================
function getSessionSecret() {
  const secret = PropertiesService.getScriptProperties().getProperty('SESSION_SECRET');
  if (!secret) {
    throw new Error(
      'SESSION_SECRET ยังไม่ได้ตั้งค่า — กรุณาไปที่ Project Settings > Script Properties แล้วเพิ่ม SESSION_SECRET'
    );
  }
  return secret;
}

// ================================================================
// Rate Limiting
// ================================================================
function isRateLimited(username) {
  const cache = CacheService.getScriptCache();
  const key   = 'login_fail_' + username.toLowerCase();
  const count = parseInt(cache.get(key) || '0', 10);
  return count >= MAX_LOGIN_ATTEMPTS;
}

function incrementRateLimit(username) {
  const cache = CacheService.getScriptCache();
  const key   = 'login_fail_' + username.toLowerCase();
  const count = parseInt(cache.get(key) || '0', 10);
  cache.put(key, String(count + 1), LOCKOUT_SECONDS);
}

function resetRateLimit(username) {
  CacheService.getScriptCache().remove('login_fail_' + username.toLowerCase());
}

// ================================================================
// Session Token
// ================================================================
function generateSessionToken(username, role) {
  const secret    = getSessionSecret();
  const timestamp = Date.now().toString();
  const payload   = `${username}|${role}|${timestamp}`;
  const b64       = Utilities.base64EncodeWebSafe(payload);
  const signature = computeHmac(b64, secret);
  const token     = b64 + '.' + signature;

  // Store in cache เป็น backup (expire 8 ชม.)
  const cacheKey = 'sess_' + signature.substring(0, 40);
  CacheService.getScriptCache().put(cacheKey, `${username}|${role}`, 28800);

  return token;
}

/**
 * [FIX-1] validateSessionToken
 * เพิ่มตรวจ token expiry จาก timestamp ที่ฝังใน payload
 * ป้องกัน token เก่าที่ cache หายแล้วยังใช้งานได้ตลอดไป
 */
function validateSessionToken(token) {
  if (!token || typeof token !== 'string') return null;

  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const b64      = parts[0];
  const givenSig = parts[1];

  // Verify HMAC signature ก่อนทุกครั้ง
  try {
    const secret      = getSessionSecret();
    const expectedSig = computeHmac(b64, secret);
    if (expectedSig !== givenSig) {
      console.warn('validateSessionToken: signature mismatch — token rejected');
      return null;
    }
  } catch (e) {
    console.error('validateSessionToken: ' + e.message);
    return null;
  }

  // Decode payload
  try {
    const payload                    = Utilities.newBlob(
                                         Utilities.base64DecodeWebSafe(b64)
                                       ).getDataAsString();
    const [username, role, timestamp] = payload.split('|');

    if (!username || !role) return null;

    // [FIX-1] ตรวจ expiry — token อายุเกิน TOKEN_TTL_MS ถือว่าหมดอายุ
    if (!timestamp || isNaN(parseInt(timestamp, 10))) {
      console.warn('validateSessionToken: missing or invalid timestamp in payload');
      return null;
    }
    const issuedAt = parseInt(timestamp, 10);
    if ((Date.now() - issuedAt) > TOKEN_TTL_MS) {
      console.warn('validateSessionToken: token expired');
      return null;
    }

    return { username, role };
  } catch (e) {
    console.error('validateSessionToken decode error: ' + e.message);
    return null;
  }
}

// ================================================================
// Helper — getSheetOrCreate
// ================================================================
function getSheetOrCreate(ss, name, headers, headerStyle) {
  let sheet = ss.getSheetByName(name);
  if (!sheet) {
    sheet = ss.insertSheet(name);
    if (headers && headers.length) {
      const hRange = sheet.getRange(1, 1, 1, headers.length);
      hRange.setValues([headers]).setFontWeight('bold');
      if (headerStyle) {
        if (headerStyle.bg)    hRange.setBackground(headerStyle.bg);
        if (headerStyle.color) hRange.setFontColor(headerStyle.color);
      }
      sheet.setFrozenRows(1);
    }
  }
  return sheet;
}

// migrateHeaders — เติม columns ที่หายไปใน sheet เดิม
function migrateHeaders(sheet, expectedHeaders) {
  if (!sheet || !expectedHeaders || !expectedHeaders.length) return;
  const currentCols = sheet.getLastColumn();
  if (currentCols < expectedHeaders.length) {
    sheet.getRange(1, 1, 1, expectedHeaders.length)
         .setValues([expectedHeaders]);
  }
}

// ================================================================
// doGet
// ================================================================
function doGet(e) {
  if (!e) e = { parameter: {} };
  const page = e.parameter.page || 'login';

  const htmlOutput = (() => {
    switch (page) {
      case 'main':
        return HtmlService.createHtmlOutputFromFile('Index')
          .setTitle('MOLDSYNC PRO — ระบบจัดการซ่อมบำรุง');

      case 'dashboard':
        return HtmlService.createHtmlOutputFromFile('AIDashboard')
          .setTitle('MOLDSYNC PRO — AI Dashboard');

      case 'admin':
        return HtmlService.createHtmlOutputFromFile('UserManagement')
          .setTitle('MOLDSYNC PRO — จัดการผู้ใช้');

      case 'pm':
        return HtmlService.createHtmlOutputFromFile('PM')
          .setTitle('MOLDSYNC PRO — Preventive Maintenance');

      case 'monthly':
        return HtmlService.createHtmlOutputFromFile('MonthlyReport')
          .setTitle('MOLDSYNC PRO — Monthly Mold Repair Report');

      case 'mold': {
        const partNo   = sanitize(e.parameter.partNo   || '', 100);
        const partName = sanitize(e.parameter.partName || '', 200);
        const template = HtmlService.createTemplateFromFile('MoldRepairRecords');
        template.partNo   = partNo;
        template.partName = partName;
        return template.evaluate()
          .setTitle('MOLDSYNC PRO — Mold Repair Records (K-F-M-009)');
      }

      case 'login':
      default:
        return HtmlService.createHtmlOutputFromFile('Login')
          .setTitle('MOLDSYNC PRO — เข้าสู่ระบบ');
    }
  })();

  return htmlOutput
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

// ================================================================
// loginUser
// ================================================================
function loginUser(data) {
  try {
    const username = sanitize(data.username || '').toLowerCase();
    const password = String(data.password || '');
    const role     = sanitize(data.role    || '');

    if (!username || !password || !role) {
      return { success: false, message: 'กรุณากรอกข้อมูลให้ครบถ้วน' };
    }

    // check rate limit ก่อน attempt
    if (isRateLimited(username)) {
      return {
        success: false,
        message: `เข้าสู่ระบบผิดพลาดเกิน ${MAX_LOGIN_ATTEMPTS} ครั้ง กรุณารอ ${LOCKOUT_SECONDS / 60} นาที`,
      };
    }

    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');

    if (!sheet) return loginUserDemo(username, password, role);

    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return loginUserDemo(username, password, role);

    const rows = sheet.getRange(2, 1, lastRow - 1, 6).getValues();

    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];

      const sheetUser   = String(row[UCOL.username] || '').trim().toLowerCase();
      const sheetPass   = String(row[UCOL.password] || '').trim();
      const sheetRole   = String(row[UCOL.role]     || '').trim();
      const sheetName   = String(row[UCOL.name]     || '');
      const sheetActive = row[UCOL.active];

      if (sheetUser !== username) continue;

      if (sheetActive === false || String(sheetActive).toLowerCase() === 'false') {
        return { success: false, message: 'บัญชีนี้ถูกระงับการใช้งาน' };
      }

      let passwordMatch = false;
      if (isHashed(sheetPass)) {
        passwordMatch = (hashPassword(password) === sheetPass);
      } else {
        passwordMatch = (sheetPass === password);
        if (passwordMatch) {
          sheet.getRange(i + 2, UCOL.password + 1).setValue(hashPassword(password));
          console.info(`loginUser: auto-upgraded password hash for ${username}`);
        }
      }

      if (!passwordMatch) {
        incrementRateLimit(username);
        return { success: false, message: 'รหัสผ่านไม่ถูกต้อง' };
      }

      if (sheetRole !== role) {
        const displayMap = {
          reporter:   'Production',
          technician: 'Maintenance',
          qc:         'QC/Supervisor',
          manager:    'Manager',
        };
        return {
          success: false,
          message: `Role ไม่ตรง — บัญชีนี้เป็น ${displayMap[sheetRole] || sheetRole}`,
        };
      }

      resetRateLimit(username);
      const appUrl       = ScriptApp.getService().getUrl();
      const sessionToken = generateSessionToken(username, sheetRole);

      console.info(`loginUser: ${username} (${role}) เข้าสู่ระบบสำเร็จ`);
      saveSystemLog({
        username, name: sheetName || username, role: sheetRole,
        action: 'LOGIN', target: '', detail: 'เข้าสู่ระบบสำเร็จ',
      });

      return {
        success:      true,
        username,
        name:         sheetName || username,
        role:         sheetRole,
        sessionToken,
        mainUrl:      appUrl + '?page=main',
      };
    }

    // ไม่เจอ user
    incrementRateLimit(username);
    return { success: false, message: 'ไม่พบชื่อผู้ใช้ในระบบ' };

  } catch (err) {
    console.error('loginUser Error: ' + err.toString());
    return { success: false, message: 'เกิดข้อผิดพลาด: ' + err.message };
  }
}

// ================================================================
// DEMO users
// ================================================================
const DEFAULT_DEMO_USERS = (() => {
  const raw = [
    { username: 'wicha',      password: '1234', role: 'reporter',   name: 'Wicha'      },
    { username: 'somchai',    password: '1234', role: 'technician', name: 'Somchai'    },
    { username: 'jarungphun', password: '1234', role: 'technician', name: 'Jarungphun' },
    { username: 'theerapong', password: '1234', role: 'technician', name: 'Theerapong' },
    { username: 'pinyo',      password: '1234', role: 'qc',         name: 'Pinyo'      },
    { username: 'theeraphan', password: '1234', role: 'manager',    name: 'Theeraphan' },
  ];
  return raw.map(u => ({ ...u, password: hashPassword(u.password) }));
})();

function isDemoModeEnabled() {
  const prop = PropertiesService.getScriptProperties().getProperty('DEMO_MODE');
  return prop === null || prop === undefined || prop.toLowerCase() !== 'false';
}

/**
 * [FIX-6] getDemoUsers
 * เพิ่ม schema validation หลัง JSON.parse เพื่อป้องกัน DEMO_USERS ที่ผิดรูปแบบ
 * crash ได้เร็วและมี error message ชัดเจน แทนที่จะ crash ที่อื่นโดยไม่มี context
 */
function getDemoUsers() {
  try {
    const prop = PropertiesService.getScriptProperties().getProperty('DEMO_USERS');
    if (prop) {
      const parsed = JSON.parse(prop);

      // [FIX-6] validate schema
      if (!Array.isArray(parsed)) {
        throw new Error('DEMO_USERS ต้องเป็น JSON array');
      }
      parsed.forEach((u, idx) => {
        if (!u.username || !u.password || !u.role || !u.name) {
          throw new Error(
            `DEMO_USERS[${idx}] ขาด field ที่จำเป็น (username, password, role, name)`
          );
        }
      });

      return parsed.map(u => ({
        ...u,
        password: isHashed(u.password) ? u.password : hashPassword(u.password),
      }));
    }
  } catch (e) {
    console.warn('getDemoUsers: ' + e.message + ' — ใช้ default DEMO_USERS แทน');
  }
  return DEFAULT_DEMO_USERS;
}

function loginUserDemo(username, password, role) {
  if (!isDemoModeEnabled()) {
    return { success: false, message: 'ไม่พบชื่อผู้ใช้ในระบบ' };
  }

  const DEMO = getDemoUsers();
  const displayMap = {
    reporter:   'Production',
    technician: 'Maintenance',
    qc:         'QC/Supervisor',
    manager:    'Manager',
  };

  const hashedInput = hashPassword(password);
  const user = DEMO.find(
    u => u.username === username && u.password === hashedInput && u.role === role
  );

  if (!user) {
    const anyMatch = DEMO.find(u => u.username === username && u.password === hashedInput);
    if (anyMatch) {
      return {
        success: false,
        message: `Role ไม่ตรง — บัญชีนี้เป็น ${displayMap[anyMatch.role]}`,
      };
    }
    incrementRateLimit(username);
    return { success: false, message: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' };
  }

  resetRateLimit(username);
  const appUrl       = ScriptApp.getService().getUrl();
  const sessionToken = generateSessionToken(user.username, user.role);

  saveSystemLog({
    username: user.username, name: user.name, role: user.role,
    action: 'LOGIN', target: '', detail: 'เข้าสู่ระบบสำเร็จ (Demo)',
  });

  return {
    success:      true,
    username:     user.username,
    name:         user.name,
    role:         user.role,
    sessionToken,
    mainUrl:      appUrl + '?page=main',
  };
}

// ================================================================
// setupUsersSheet
// ================================================================
function setupUsersSheet() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  if (ss.getSheetByName('Users')) return 'Sheet Users มีอยู่แล้ว';

  const headers = ['username', 'password', 'role', 'name', 'email', 'active'];
  const sheet   = getSheetOrCreate(ss, 'Users', headers, { bg: '#1e293b', color: '#ffffff' });

  const defaultUsers = [
    ['wicha',      hashPassword('1234'), 'reporter',   'Wicha',      '', true],
    ['somchai',    hashPassword('1234'), 'technician', 'Somchai',    '', true],
    ['jarungphun', hashPassword('1234'), 'technician', 'Jarungphun', '', true],
    ['theerapong', hashPassword('1234'), 'technician', 'Theerapong', '', true],
    ['pinyo',      hashPassword('1234'), 'qc',         'Pinyo',      '', true],
    ['theeraphan', hashPassword('1234'), 'manager',    'Theeraphan', '', true],
  ];

  sheet.getRange(2, 1, defaultUsers.length, headers.length).setValues(defaultUsers);
  sheet.autoResizeColumns(1, headers.length);
  return 'สร้าง Sheet Users สำเร็จ';
}

function migratePasswordsToHash() {
  const ss    = SpreadsheetApp.getActiveSpreadsheet();
  const sheet = ss.getSheetByName('Users');
  if (!sheet || sheet.getLastRow() <= 1) return 'ไม่มีข้อมูลผู้ใช้';

  const rows   = sheet.getRange(2, 1, sheet.getLastRow() - 1, 6).getValues();
  let upgraded = 0;

  rows.forEach((row, i) => {
    const pass = String(row[UCOL.password] || '').trim();
    if (!isHashed(pass) && pass !== '') {
      sheet.getRange(i + 2, UCOL.password + 1).setValue(hashPassword(pass));
      upgraded++;
    }
  });

  return `Migration เสร็จ: อัปเกรด ${upgraded} บัญชี`;
}

// ================================================================
// calculateStatus
// ================================================================
function calculateStatus(row) {
  if (!row || !Array.isArray(row)) return 'รอดำเนินการ';

  const getVal = (idx) =>
    (row[idx] !== undefined && row[idx] !== null) ? String(row[idx]).trim() : '';

  const hasQC     = getVal(COL.qcApprove) !== '';
  const hasQCFail = getVal(COL.qcFail)    !== '';
  const hasEnd    = getVal(COL.end)        !== '';
  const hasStart  = getVal(COL.start)      !== '';

  if (hasQC)               return 'เสร็จสิ้น';
  if (hasQCFail && !hasQC) return 'QC ไม่ผ่าน';
  if (hasEnd && !hasQC)    return 'ซ่อมเสร็จ รอ Approve';
  if (hasStart)            return 'กำลังซ่อม';
  return 'รอดำเนินการ';
}

// ================================================================
// getRepairHistory
// ================================================================
function getRepairHistory() {
  try {
    const ss      = SpreadsheetApp.getActiveSpreadsheet();
    const sheet   = ss.getSheetByName('Repairs');
    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return [];

    const readRows = Math.min(lastRow - 1, MAX_HISTORY);
    const startRow = lastRow - readRows + 1;

    const data = sheet.getRange(startRow, 1, readRows, TOTAL_COLS).getDisplayValues();

    const clean = (val) => {
      const str = val ? String(val).trim() : '';
      return str === '-' ? '' : str;
    };

    // [FIX-9] อ่านจาก bottom ของ sheet (แถวใหม่สุด) แล้ว reverse เพื่อให้ได้
    //         เรียงจากใหม่→เก่า (newest first) สำหรับแสดงใน UI
    return data
      .map((row, index) => ({
        rowId:        startRow + index,
        id:           clean(row[COL.id]),
        partName:     clean(row[COL.partName]),
        partNo:       clean(row[COL.partNo]),
        date:         clean(row[COL.date]),
        urgency:      clean(row[COL.urgency]) || 'ปกติ',
        status:       calculateStatus(row),
        partsCost:    parseFloat(clean(row[COL.partsCost]) || '0') || 0,
        laborCost:    parseFloat(clean(row[COL.laborCost]) || '0') || 0,
        qcFail:       clean(row[COL.qcFail]),
        qcFailReason: clean(row[COL.qcFailReason]),
        rawData:      row.map(cell => clean(cell)),
      }))
      .filter(r => r.id !== '')
      .reverse(); // newest first
  } catch (e) {
    console.error('getRepairHistory Error: ' + e.toString());
    return [];
  }
}

// ================================================================
// parseDateTime
// [FIX-4] เพิ่มแปลงปี พ.ศ. → ค.ศ. สอดคล้องกับ parseDate()
// ================================================================
function parseDateTime(dateStr, timeStr) {
  if (!dateStr || !timeStr) return null;
  let year, month, day;

  if (dateStr.includes('-')) {
    const parts = dateStr.split('-');
    if (parts[0].length === 4) {
      year  = parseInt(parts[0], 10);
      month = parseInt(parts[1], 10) - 1;
      day   = parseInt(parts[2], 10);
    } else {
      day   = parseInt(parts[0], 10);
      month = parseInt(parts[1], 10) - 1;
      year  = parseInt(parts[2], 10);
    }
  } else if (dateStr.includes('/')) {
    const parts = dateStr.split('/');
    day   = parseInt(parts[0], 10);
    month = parseInt(parts[1], 10) - 1;
    year  = parseInt(parts[2], 10);
  } else {
    return null;
  }

  // [FIX-4] แปลง พ.ศ. → ค.ศ.
  if (year > 2500) year -= 543;

  const [hours, minutes] = timeStr.split(':').map(Number);
  return new Date(year, month, day, hours, minutes, 0, 0);
}

// ================================================================
// calculateNetWorkMinutes
// [FIX-8] เพิ่ม comment ระบุ shift แต่ละ block
// ================================================================
function calculateNetWorkMinutes(startTimeStr, endTimeStr) {
  if (!startTimeStr || !endTimeStr) return 0;
  const toMin  = (t) => { const p = String(t).split(':').map(Number); return p[0] * 60 + (p[1] || 0); };
  const sMin   = toMin(startTimeStr);
  const eMin   = toMin(endTimeStr);

  // [FIX-8] Work shift blocks (นาทีนับจากเที่ยงคืน)
  // ปรับ block เหล่านี้ให้ตรงกับ shift จริงของโรงงาน
  const blocks = [
    { s:  470, e:  590 },  // Shift 1 ช่วงที่ 1: 07:50–09:50
    { s:  600, e:  720 },  // Shift 1 ช่วงที่ 2: 10:00–12:00
    { s:  780, e:  900 },  // Shift 1 ช่วงที่ 3: 13:00–15:00
    { s:  910, e: 1020 },  // Shift 1 ช่วงที่ 4: 15:10–17:00
    { s: 1050, e: 1200 },  // OT/Shift 2:        17:30–20:00
  ];

  let total = 0;
  blocks.forEach(b => {
    const overlapS = Math.max(sMin, b.s);
    const overlapE = Math.min(eMin, b.e);
    if (overlapS < overlapE) total += (overlapE - overlapS);
  });
  return total;
}

// ================================================================
// calculateLaborCost
// [FIX-7] skip การคำนวณวันสุดท้ายถ้า endTime เป็น "00:00"
//         ป้องกันนับ 0 นาทีของวันถัดไปซ้ำ
// ================================================================
function calculateLaborCost(startDate, startTime, endDate, endTime, rate = 70) {
  const startObj = parseDateTime(startDate, startTime);
  const endObj   = parseDateTime(endDate,   endTime);

  if (!startObj || !endObj || startObj >= endObj) return 0;

  let totalMins = 0;

  // ถ้าวันเดียวกัน คำนวณตรง
  if (startObj.toDateString() === endObj.toDateString()) {
    if (startObj.getDay() !== 0) {
      totalMins = calculateNetWorkMinutes(startTime, endTime);
    }
    return parseFloat(((totalMins / 60) * rate).toFixed(2));
  }

  // ข้ามวัน — iterate ทีละวัน (O(n-days) ไม่ใช่ O(n-minutes))
  let curr = new Date(startObj.getTime());

  // วันแรก: จาก startTime → 23:59
  if (curr.getDay() !== 0) {
    totalMins += calculateNetWorkMinutes(startTime, '23:59');
  }
  curr.setDate(curr.getDate() + 1);
  curr.setHours(0, 0, 0, 0);

  // วันกลาง: full day work minutes
  while (curr.toDateString() !== endObj.toDateString()) {
    if (curr.getDay() !== 0) {
      totalMins += calculateNetWorkMinutes('00:00', '23:59');
    }
    curr.setDate(curr.getDate() + 1);
  }

  // [FIX-7] วันสุดท้าย: skip ถ้า endTime คือ "00:00"
  // (หมายความว่า end ตรงกับเที่ยงคืนของวันนั้น ไม่มีชั่วโมงทำงานในวันนั้น)
  if (endObj.getDay() !== 0 && endTime !== '00:00') {
    totalMins += calculateNetWorkMinutes('00:00', endTime);
  }

  return parseFloat(((totalMins / 60) * rate).toFixed(2));
}

// ================================================================
// saveReport
// [FIX-2] validate sessionToken จริงก่อน write
//         แทนการ trust data.sessionUsername ที่มาจาก client โดยตรง
// ================================================================
function saveReport(data) {
  // [FIX-2] Validate session ก่อนทุกอย่าง
  // รองรับทั้ง sessionToken (ใหม่) และ sessionUsername (legacy client เก่า)
  // TODO: เมื่อ client ทุก page ส่ง sessionToken ครบแล้ว ให้ลบ legacy path ออก
  let sessionUsername;
  let sessionRole = '';

  if (data.sessionToken) {
    const session = validateSessionToken(data.sessionToken);
    if (!session) {
      return { success: false, message: 'Session หมดอายุหรือไม่ถูกต้อง กรุณาเข้าสู่ระบบใหม่' };
    }
    sessionUsername = session.username;
    sessionRole     = session.role;
  } else if (data.sessionUsername) {
    // Legacy fallback: client เก่าที่ยังไม่ส่ง sessionToken
    // ยอมรับได้ชั่วคราว แต่ไม่มี signature verification
    console.warn('saveReport: legacy sessionUsername path — กรุณาอัปเดต client ให้ส่ง sessionToken');
    sessionUsername = sanitize(data.sessionUsername || '', 100);
    sessionRole     = sanitize(data.sessionRole     || '', 50);
  } else {
    return { success: false, message: 'กรุณาเข้าสู่ระบบก่อนบันทึกข้อมูล' };
  }

  // Validate required fields
  if (!sanitize(data.partName)) {
    return { success: false, message: 'กรุณาระบุชื่อชิ้นงาน (partName)' };
  }
  if (!sanitize(data.customer)) {
    return { success: false, message: 'กรุณาระบุชื่อลูกค้า (customer)' };
  }

  const pick = (newVal, oldVal) => (newVal !== undefined ? newVal : oldVal);
  const s    = (val, maxLen) => sanitize(val, maxLen);

  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Repairs');

    let dateStr = s(data.date || '');
    if (!dateStr) {
      dateStr = Utilities.formatDate(new Date(), 'GMT+7', 'dd/MM/yyyy');
    } else if (dateStr.includes('-')) {
      const p = dateStr.split('-');
      dateStr = `${p[2]}/${p[1]}/${p[0]}`;
    }

    // —— UPDATE ——
    if (data.rowId) {
      const rowNum = parseInt(data.rowId, 10);
      if (isNaN(rowNum) || rowNum <= 1 || rowNum > sheet.getLastRow()) {
        return { success: false, message: `rowId ไม่ถูกต้อง: ${data.rowId}` };
      }

      const existingRow = sheet.getRange(rowNum, 1, 1, TOTAL_COLS).getDisplayValues()[0];

      let finalLaborCost = parseFloat(s(data.laborCost || '0')) || 0;
      if (finalLaborCost === 0) {
        const effectiveStart      = data.start              !== undefined ? data.start              : existingRow[COL.start];
        const effectiveEnd        = data.end                !== undefined ? data.end                : existingRow[COL.end];
        const effectiveRepairDate = data.repairDate         !== undefined ? data.repairDate         : existingRow[COL.repairDate];
        const effectiveDate       = data.date               !== undefined ? data.date               : existingRow[COL.date];
        const effectiveErd        = data.estimateRepairDate !== undefined ? data.estimateRepairDate : existingRow[COL.estimateRepairDate];
        if (effectiveStart && effectiveEnd) {
          const startDate = effectiveRepairDate || effectiveDate;
          const endDate   = effectiveErd || effectiveRepairDate || effectiveDate;
          finalLaborCost  = calculateLaborCost(startDate, effectiveStart, endDate, effectiveEnd, 70);
        }
      }

      const updatedRow = [
        pick(s(data.id),                 existingRow[COL.id]),
        pick(s(data.partName, 200),      existingRow[COL.partName]),
        pick(s(data.partNo, 100),        existingRow[COL.partNo]),
        pick(s(data.customer, 200),      existingRow[COL.customer]),
        pick(s(data.date),               existingRow[COL.date]),
        pick(s(data.process, 200),       existingRow[COL.process]),
        pick(s(data.step, 200),          existingRow[COL.step]),
        pick(s(data.problem, 500),       existingRow[COL.problem]),
        pick(s(data.reporter, 100),      existingRow[COL.reporter]),
        pick(s(data.repairDetail, 1000), existingRow[COL.repairDetail]),
        pick(s(data.start),              existingRow[COL.start]),
        pick(s(data.end),                existingRow[COL.end]),
        pick(s(data.operator, 100),      existingRow[COL.operator]),
        pick(s(data.chief, 100),         existingRow[COL.chief]),
        pick(s(data.manager, 100),       existingRow[COL.manager]),
        pick(s(data.repairDate),         existingRow[COL.repairDate]),
        pick(s(data.urgency),            existingRow[COL.urgency]),
        pick(s(data.qcApprove, 100),     existingRow[COL.qcApprove]),
        pick(s(data.estimateRepairDate), existingRow[COL.estimateRepairDate]),
        pick(s(data.model, 200),         existingRow[COL.model]),
        parseFloat(pick(s(data.partsCost), existingRow[COL.partsCost]) || '0') || 0,
        finalLaborCost,
        pick(s(data.qcFail),             existingRow[COL.qcFail])       || '',
        pick(s(data.qcFailReason, 500),  existingRow[COL.qcFailReason]) || '',
      ];

      sheet.getRange(rowNum, 1, 1, TOTAL_COLS).setValues([updatedRow]);

      // [FIX-2] ใช้ sessionUsername จาก validated token แทน data.sessionUsername
      saveSystemLog({
        username: sessionUsername,
        name:     s(data.sessionName || ''),
        role:     sessionRole,
        action:   'UPDATE_TICKET',
        target:   updatedRow[COL.id]   || '',
        detail:   `Part: ${updatedRow[COL.partName]} | Customer: ${updatedRow[COL.customer]} | Status: ${calculateStatus(updatedRow)}`,
      });

      return { success: true, id: updatedRow[COL.id] };
    }

    // —— INSERT ——
    let finalLaborCost = parseFloat(s(data.laborCost || '0')) || 0;
    if (finalLaborCost === 0 && data.start && data.end) {
      const startDate = data.repairDate || data.date;
      const endDate   = data.estimateRepairDate || data.repairDate || data.date;
      finalLaborCost  = calculateLaborCost(startDate, s(data.start), endDate, s(data.end), 70);
    }

    const lock = LockService.getScriptLock();
    lock.waitLock(15000);
    try {
      let newId = s(data.id || '');
      if (!newId) {
        const lastRow = sheet.getLastRow();
        let maxRun = 0;
        if (lastRow > 1) {
          const idCol = sheet.getRange(2, COL.id + 1, lastRow - 1, 1).getValues();
          idCol.forEach(([existingId]) => {
            const idStr = String(existingId || '');
            if (idStr.includes('-')) {
              const parts  = idStr.split('-');
              const runNum = parseInt(parts[parts.length - 1], 10);
              if (!isNaN(runNum) && runNum > maxRun) maxRun = runNum;
            }
          });
        }
        newId = `KNE-${dateStr}-${String(maxRun + 1).padStart(2, '0')}`;
      }

      const newRow = [
        newId,
        s(data.partName,      200),
        s(data.partNo,        100),
        s(data.customer,      200),
        s(data.date               || ''),
        s(data.process,       200),
        s(data.step,          200),
        s(data.problem,       500),
        s(data.reporter,      100),
        s(data.repairDetail, 1000),
        s(data.start              || ''),
        s(data.end                || ''),
        s(data.operator,      100),
        s(data.chief,         100),
        s(data.manager,       100),
        s(data.repairDate         || ''),
        s(data.urgency            || 'ปกติ'),
        s(data.qcApprove      || ''),
        s(data.estimateRepairDate || ''),
        s(data.model,         200),
        parseFloat(s(data.partsCost || '0')) || 0,
        finalLaborCost,
        s(data.qcFail         || ''),
        s(data.qcFailReason,  500),
      ];

      sheet.appendRow(newRow);

      // [FIX-2] ใช้ sessionUsername จาก validated token
      saveSystemLog({
        username: sessionUsername,
        name:     s(data.sessionName || ''),
        role:     sessionRole,
        action:   'CREATE_TICKET',
        target:   newId,
        detail:   `Part: ${s(data.partName)} | Customer: ${s(data.customer)} | Urgency: ${s(data.urgency) || 'ปกติ'}`,
      });

      return { success: true, id: newId };
    } finally {
      lock.releaseLock();
    }
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

// ================================================================
// getDashboardData
// ================================================================
function getDashboardData() {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Repairs');

    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return {
      total: 0, completed: 0, inprogress: 0, pending: 0, qcFail: 0,
      monthly: {}, pendingList: [], partStats: [],
      truncated: false,
    };

    const readRows  = Math.min(lastRow - 1, MAX_DASHBOARD_ROWS);
    const startRow  = lastRow - readRows + 1;
    const truncated = (lastRow - 1) > MAX_DASHBOARD_ROWS;

    const data = sheet.getRange(startRow, 1, readRows, TOTAL_COLS).getValues();

    const monthNames = ['ม.ค.','ก.พ.','มี.ค.','เม.ย.','พ.ค.','มิ.ย.',
                        'ก.ค.','ส.ค.','ก.ย.','ต.ค.','พ.ย.','ธ.ค.'];

    let total = 0, completed = 0, inprogress = 0, pending = 0, qcFailCount = 0;
    const monthly = {}, pendingList = [], partCounts = {};

    data.forEach(row => {
      const getId = (idx) => {
        const v = row[idx];
        return v !== null && v !== undefined ? String(v).trim() : '';
      };

      if (!getId(COL.id)) return;
      total++;

      const rowStr = row.map(v => (v instanceof Date)
        ? Utilities.formatDate(v, 'GMT+7', 'dd/MM/yyyy')
        : String(v === null || v === undefined ? '' : v));

      const status   = calculateStatus(rowStr);
      const partName = getId(COL.partName) || 'ไม่ระบุ';
      const partNo   = getId(COL.partNo)   || 'ไม่ระบุ';
      const urgency  = getId(COL.urgency)  || 'ปกติ';

      let dateStr = '';
      const rawDate = row[COL.date];
      if (rawDate instanceof Date) {
        dateStr = Utilities.formatDate(rawDate, 'GMT+7', 'dd/MM/yyyy');
      } else {
        dateStr = String(rawDate || '').trim();
      }

      if (status === 'เสร็จสิ้น') {
        completed++;
      } else if (status === 'QC ไม่ผ่าน') {
        qcFailCount++;
        inprogress++;
      } else if (status === 'กำลังซ่อม' || status === 'ซ่อมเสร็จ รอ Approve') {
        inprogress++;
      } else {
        pending++;
      }

      if (status !== 'เสร็จสิ้น') {
        pendingList.push({ id: getId(COL.id), partName, partNo, date: dateStr, urgency, rawData: rowStr });
      }

      const partKey = `${partName}|||${partNo}`;
      if (!partCounts[partKey]) partCounts[partKey] = { name: partName, no: partNo, count: 0 };
      partCounts[partKey].count++;

      let monthStr = 'ไม่ระบุ';
      if (dateStr) {
        const sep   = dateStr.includes('/') ? '/' : (dateStr.includes('-') ? '-' : null);
        const parts = sep ? dateStr.split(sep) : [];
        if (parts.length >= 2) {
          const mIdx = parseInt(parts[1], 10) - 1;
          const yr   = sep === '/' ? (parts[2] || new Date().getFullYear()) : parts[0];
          if (mIdx >= 0 && mIdx <= 11) monthStr = `${monthNames[mIdx]} ${yr}`;
        }
      }

      if (!monthly[monthStr]) monthly[monthStr] = { total: 0, completed: 0, inprogress: 0, pending: 0, qcFail: 0 };
      monthly[monthStr].total++;
      if (status === 'เสร็จสิ้น') {
        monthly[monthStr].completed++;
      } else if (status === 'QC ไม่ผ่าน') {
        monthly[monthStr].qcFail++;
        monthly[monthStr].inprogress++;
      } else if (status === 'กำลังซ่อม' || status === 'ซ่อมเสร็จ รอ Approve') {
        monthly[monthStr].inprogress++;
      } else {
        monthly[monthStr].pending++;
      }
    });

    const partStats = Object.values(partCounts).sort((a, b) => b.count - a.count).slice(0, 5);

    return {
      total, completed, inprogress, pending,
      qcFail: qcFailCount,
      monthly,
      pendingList: pendingList.reverse(),
      partStats,
      truncated,
    };

  } catch (e) {
    console.error('getDashboardData Error: ' + e.toString());
    return { error: e.toString() };
  }
}

// ================================================================
// getCostSummary
// ================================================================
function getCostSummary() {
  try {
    const ss      = SpreadsheetApp.getActiveSpreadsheet();
    const sheet   = ss.getSheetByName('Repairs');
    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return {
      byPart: [], byCustomer: [], byMonth: [],
      totals: { parts: 0, labor: 0, grand: 0 },
    };

    const readRows = Math.min(lastRow - 1, MAX_DASHBOARD_ROWS);
    const startRow = lastRow - readRows + 1;
    const data     = sheet.getRange(startRow, 1, readRows, TOTAL_COLS).getDisplayValues();

    const monthNames = ['ม.ค.','ก.พ.','มี.ค.','เม.ย.','พ.ค.','มิ.ย.',
                        'ก.ค.','ส.ค.','ก.ย.','ต.ค.','พ.ย.','ธ.ค.'];

    const byPart     = {};
    const byCustomer = {};
    const byMonth    = {};
    let grandParts = 0, grandLabor = 0;

    data.forEach(row => {
      const id = String(row[COL.id] || '').trim();
      if (!id) return;

      const partKey = `${String(row[COL.partName]||'ไม่ระบุ').trim()}|||${String(row[COL.partNo]||'').trim()}`;
      const custKey = String(row[COL.customer]  || 'ไม่ระบุ').trim();
      const dateStr = String(row[COL.date]      || '').trim();

      const parts = parseFloat(String(row[COL.partsCost] || '0').replace(/,/g, '')) || 0;
      const labor = parseFloat(String(row[COL.laborCost] || '0').replace(/,/g, '')) || 0;

      grandParts += parts;
      grandLabor += labor;

      if (!byPart[partKey]) byPart[partKey] = {
        name:  String(row[COL.partName]||'ไม่ระบุ').trim(),
        no:    String(row[COL.partNo]  ||'').trim(),
        parts: 0, labor: 0, count: 0,
      };
      byPart[partKey].parts += parts;
      byPart[partKey].labor += labor;
      byPart[partKey].count++;

      if (!byCustomer[custKey]) byCustomer[custKey] = { customer: custKey, parts: 0, labor: 0, count: 0 };
      byCustomer[custKey].parts += parts;
      byCustomer[custKey].labor += labor;
      byCustomer[custKey].count++;

      let monthStr = 'ไม่ระบุ';
      if (dateStr) {
        const sep    = dateStr.includes('/') ? '/' : (dateStr.includes('-') ? '-' : null);
        const dparts = sep ? dateStr.split(sep) : [];
        if (dparts.length >= 3) {
          const mIdx = parseInt(dparts[1], 10) - 1;
          const yr   = sep === '/' ? dparts[2] : dparts[0];
          if (mIdx >= 0 && mIdx <= 11) monthStr = `${monthNames[mIdx]} ${yr}`;
        }
      }
      if (!byMonth[monthStr]) byMonth[monthStr] = { month: monthStr, parts: 0, labor: 0, count: 0, _sortKey: dateStr };
      byMonth[monthStr].parts += parts;
      byMonth[monthStr].labor += labor;
      byMonth[monthStr].count++;
    });

    return {
      byPart:     Object.values(byPart)    .sort((a, b) => (b.parts + b.labor) - (a.parts + a.labor)).slice(0, 10),
      byCustomer: Object.values(byCustomer).sort((a, b) => (b.parts + b.labor) - (a.parts + a.labor)).slice(0, 10),
      byMonth:    Object.values(byMonth)   .sort((a, b) => a._sortKey.localeCompare(b._sortKey)),
      totals: {
        parts: grandParts,
        labor: grandLabor,
        grand: grandParts + grandLabor,
      },
    };

  } catch (e) {
    console.error('getCostSummary Error: ' + e.toString());
    return { error: e.toString() };
  }
}

// ================================================================
// archiveOldData
// [FIX-3] นับ actualArchived จาก diff ก่อน/หลัง setValues
//         แม่นยำกว่าการคำนวณจาก getLastRow() ที่อาจนับ header ผิด
// ================================================================
function archiveOldData() {
  const ss        = SpreadsheetApp.getActiveSpreadsheet();
  const mainSheet = ss.getSheetByName('Repairs');

  const archiveSheetName = 'Archive_' + new Date().getFullYear();
  const headers          = mainSheet.getRange(1, 1, 1, TOTAL_COLS).getValues()[0];
  const archiveSheet     = getSheetOrCreate(ss, archiveSheetName, headers, { bg: '#1e293b', color: '#ffffff' });

  const data = mainSheet.getDataRange().getDisplayValues();
  if (data.length <= 1) return 'ไม่มีข้อมูล';

  const rowsToArchive = [];
  const rowsToKeep    = [data[0]];

  for (let i = 1; i < data.length; i++) {
    const row = data[i];
    if (calculateStatus(row) === 'เสร็จสิ้น') {
      rowsToArchive.push(row.slice(0, TOTAL_COLS));
    } else {
      rowsToKeep.push(row);
    }
  }

  if (rowsToArchive.length === 0) return 'ไม่มีรายการที่เสร็จสิ้น';

  // [FIX-3] บันทึก row count ก่อน write เพื่อ diff ที่แม่นยำ
  const rowsBefore      = archiveSheet.getLastRow();
  const archiveStartRow = rowsBefore + 1;
  archiveSheet
    .getRange(archiveStartRow, 1, rowsToArchive.length, TOTAL_COLS)
    .setValues(rowsToArchive);

  // [FIX-3] diff จาก snapshot ก่อน/หลัง ไม่ใช่คำนวณจาก lastRow − startRow
  const actualArchived = archiveSheet.getLastRow() - rowsBefore;
  if (actualArchived < rowsToArchive.length) {
    throw new Error(
      `Archive ไม่สมบูรณ์: คาดหวัง ${rowsToArchive.length} แถว แต่ได้ ${actualArchived} แถว — ยกเลิกการ clear ข้อมูลหลัก`
    );
  }

  // Verify แล้วจึง clear
  mainSheet.clearContents();
  mainSheet.getRange(1, 1, rowsToKeep.length, TOTAL_COLS).setValues(rowsToKeep);
  mainSheet.getRange(1, 1, 1, TOTAL_COLS).setFontWeight('bold');

  saveSystemLog({
    username: 'system', name: 'System', role: 'manager',
    action: 'ARCHIVE', target: archiveSheetName,
    detail: `ย้าย ${rowsToArchive.length} รายการ`,
  });

  return `ย้ายข้อมูลที่เสร็จสิ้นจำนวน ${rowsToArchive.length} รายการ ไปยัง ${archiveSheetName}`;
}

// ================================================================
// getDefectAnalysis
// ================================================================
function getDefectAnalysis() {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Repairs');
    const data  = sheet.getDataRange().getDisplayValues();
    if (data.length <= 1) return null;

    const rows     = data.slice(1);
    const analysis = { topProblems: {}, repeatedFix: [], machineHealth: {} };
    const repairLog = {};

    rows.forEach((row) => {
      const partName = row[COL.partName];
      const partNo   = row[COL.partNo];
      const problem  = row[COL.problem];
      const dateStr  = row[COL.date];
      const id       = row[COL.id];

      if (!partName || !problem) return;

      analysis.topProblems[problem] = (analysis.topProblems[problem] || 0) + 1;

      const repeatKey   = `${partName}|${partNo}|${problem}`;
      const currentDate = parseDate(dateStr);

      if (!repairLog[repeatKey]) repairLog[repeatKey] = [];

      repairLog[repeatKey].forEach(prev => {
        const diffDays = Math.abs((currentDate - prev.date) / 86400000);
        if (diffDays > 0 && diffDays <= 15) {
          analysis.repeatedFix.push({
            id,
            prevId:   prev.id,
            part:     partName,
            problem,
            daysGap:  Math.floor(diffDays),
            date:     dateStr,
            prevDate: prev.dateStr,
          });
        }
      });

      repairLog[repeatKey].push({ date: currentDate, id, dateStr });
    });

    analysis.topProblems = Object.entries(analysis.topProblems)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);

    return analysis;

  } catch (e) {
    console.error('getDefectAnalysis Error: ' + e.toString());
    return { error: e.toString() };
  }
}

// ================================================================
// parseDate
// ================================================================
function parseDate(str) {
  if (!str) return new Date();
  const parts = String(str).split('/');
  if (parts.length === 3) {
    let year = parseInt(parts[2], 10);
    if (year > 2500) year -= 543;
    return new Date(year, parseInt(parts[1], 10) - 1, parseInt(parts[0], 10));
  }
  const isoParts = String(str).split('-');
  if (isoParts.length === 3) {
    let year = parseInt(isoParts[0], 10);
    if (year > 2500) year -= 543;
    return new Date(year, parseInt(isoParts[1], 10) - 1, parseInt(isoParts[2], 10));
  }
  return new Date(str);
}

// ================================================================
// getAppUrl
// ================================================================
function getAppUrl() {
  return ScriptApp.getService().getUrl();
}

// ================================================================
// saveTroubleshootChecklist
// ================================================================
function saveTroubleshootChecklist(data) {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = getSheetOrCreate(
      ss, 'TroubleshootLog',
      ['Timestamp', 'Operator', 'Problem Title', 'Completed Steps', 'Status'],
      { bg: '#f3f3f3', color: '#000000' }
    );

    const timestamp = Utilities.formatDate(new Date(), 'GMT+7', 'dd/MM/yyyy HH:mm:ss');
    const nextRow   = sheet.getLastRow() + 1;

    sheet.getRange(nextRow, 1, 1, 5).setValues([[
      timestamp,
      sanitize(data.operator || 'Unspecified', 100),
      sanitize(data.title    || '', 200),
      (data.steps || []).map(s => sanitize(s, 200)).join(', '),
      'Completed',
    ]]);

    return { success: true };

  } catch (e) {
    console.error('saveTroubleshootChecklist Error: ' + e.toString());
    return { success: false, error: e.toString() };
  }
}

// ================================================================
// askGemini
// ================================================================
function askGroq(prompt, systemContext) {
  const GROQ_API_KEY = PropertiesService.getScriptProperties()
    .getProperty('GROQ_API_KEY');
  if (!GROQ_API_KEY) return '__FALLBACK__';

  // Models ที่ยังใช้ได้ใน 2025
  const MODELS = [
    'llama-3.3-70b-versatile',
    'llama-3.1-8b-instant',
    'mixtral-8x7b-32768',
  ];

  const payload = {
    messages: [
      {
        role: 'system',
        content: systemContext || 'คุณคือ MoldSync AI ผู้ช่วยซ่อมบำรุงแม่พิมพ์ปั๊มโลหะ ตอบภาษาไทย กระชับ ชัดเจน'
      },
      { role: 'user', content: prompt },
    ],
    temperature: 0.4,
    max_tokens:  2000,
  };

  for (const model of MODELS) {
    try {
      const response = UrlFetchApp.fetch(
        'https://api.groq.com/openai/v1/chat/completions',
        {
          method:             'post',
          contentType:        'application/json',
          headers:            { 'Authorization': 'Bearer ' + GROQ_API_KEY },
          payload:            JSON.stringify({ ...payload, model }),
          muteHttpExceptions: true,
          deadline:           29,
        }
      );

      const httpCode = response.getResponseCode();
      const json     = JSON.parse(response.getContentText());

      if (httpCode === 200 && json.choices?.[0]?.message?.content) {
        console.info('askGroq: OK via ' + model);
        return json.choices[0].message.content;
      }

      console.warn('askGroq: ' + model + ' → HTTP ' + httpCode + ' | ' + (json.error?.message || ''));

    } catch (e) {
      console.error('askGroq ' + model + ': ' + e.message);
    }
  }

  return '__FALLBACK__';
}

// ================================================================
// saveAuditLog — delegate ไป saveSystemLog
// ================================================================
function saveAuditLog(data) {
  return saveSystemLog({
    username: data.username || '',
    name:     data.name     || '',
    role:     data.role     || '',
    action:   data.action   || 'UPDATE',
    target:   data.ticketId || '',
    detail:   data.detail   || '',
  });
}

// ================================================================
// User Management
// ================================================================
function getUsers() {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet || sheet.getLastRow() <= 1) return [];

    const rows = sheet.getRange(2, 1, sheet.getLastRow() - 1, 6).getValues();
    return rows
      .filter(r => String(r[UCOL.username] || '').trim() !== '')
      .map((r, i) => ({
        rowId:    i + 2,
        username: String(r[UCOL.username] || '').trim(),
        role:     String(r[UCOL.role]     || '').trim(),
        name:     String(r[UCOL.name]     || '').trim(),
        email:    String(r[UCOL.email]    || '').trim(),
        active:   r[UCOL.active] === true || String(r[UCOL.active]).toLowerCase() === 'true',
      }));
  } catch (e) {
    console.error('getUsers Error: ' + e.toString());
    return [];
  }
}

function addUser(data, callerUsername = 'unknown') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet Users' };

    const newUsername = sanitize(data.username || '').toLowerCase();
    if (!newUsername) return { success: false, message: 'username ไม่ถูกต้อง' };

    const existing = getUsers();
    if (existing.some(u => u.username.toLowerCase() === newUsername)) {
      return { success: false, message: `Username "${newUsername}" มีอยู่แล้ว` };
    }

    const nextRow = sheet.getLastRow() + 1;
    sheet.getRange(nextRow, 1, 1, 6).setValues([[
      newUsername,
      hashPassword(data.password),
      sanitize(data.role,  20),
      sanitize(data.name, 100),
      sanitize(data.email, 200) || '',
      data.active !== false,
    ]]);

    saveSystemLog({
      username: callerUsername,
      name: '', role: 'manager',
      action: 'ADD_USER', target: newUsername,
      detail: `Role: ${sanitize(data.role)} | Name: ${sanitize(data.name)}`,
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

function editUser(data, callerUsername = 'unknown') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet Users' };

    const rowNum = parseInt(data.rowId, 10);
    if (isNaN(rowNum) || rowNum <= 1) return { success: false, message: 'rowId ไม่ถูกต้อง' };

    const row = sheet.getRange(rowNum, 1, 1, 6).getValues()[0];

    sheet.getRange(rowNum, 1, 1, 6).setValues([[
      row[UCOL.username],
      row[UCOL.password],
      sanitize(data.role  || row[UCOL.role],   20),
      sanitize(data.name  || row[UCOL.name],  100),
      data.email  !== undefined ? sanitize(data.email, 200) : row[UCOL.email],
      data.active !== undefined ? data.active : row[UCOL.active],
    ]]);

    saveSystemLog({
      username: callerUsername,
      name: '', role: 'manager',
      action: 'EDIT_USER', target: row[UCOL.username],
      detail: `Role: ${sanitize(data.role)} | Name: ${sanitize(data.name)}`,
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

function toggleUserActive(data, callerUsername = 'unknown') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet Users' };

    sheet.getRange(parseInt(data.rowId, 10), UCOL.active + 1).setValue(data.active);

    saveSystemLog({
      username: callerUsername,
      name: '', role: 'manager',
      action: 'TOGGLE_USER', target: `RowId:${data.rowId}`,
      detail: `active: ${data.active}`,
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

function deleteUser(data, callerUsername = 'unknown') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet Users' };

    const rowNum = parseInt(data.rowId, 10);
    if (isNaN(rowNum) || rowNum <= 1 || rowNum > sheet.getLastRow()) {
      return { success: false, message: 'rowId ไม่ถูกต้อง' };
    }
    sheet.deleteRow(rowNum);

    saveSystemLog({
      username: callerUsername,
      name: '', role: 'manager',
      action: 'DELETE_USER', target: `RowId:${data.rowId}`,
      detail: '',
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

function changePassword(data, callerUsername = 'unknown') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Users');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet Users' };

    if (!data.password || data.password.length < 4) {
      return { success: false, message: 'รหัสผ่านต้องมีอย่างน้อย 4 ตัวอักษร' };
    }

    sheet.getRange(parseInt(data.rowId, 10), UCOL.password + 1)
         .setValue(hashPassword(data.password));

    saveSystemLog({
      username: callerUsername,
      name: '', role: 'manager',
      action: 'CHANGE_PASSWORD', target: `RowId:${data.rowId}`,
      detail: 'เปลี่ยนรหัสผ่าน',
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

// ================================================================
// PM Functions
// ================================================================
const PM_COLS = 11;

function getPMList() {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('PM');
    if (!sheet || sheet.getLastRow() <= 1) return [];

    return sheet.getRange(2, 1, sheet.getLastRow() - 1, PM_COLS)
      .getDisplayValues()
      .filter(r => r[0])
      .map((r, i) => ({
        rowId:         i + 2,
        pmId:          r[0],
        partName:      r[1],
        partNo:        r[2],
        customer:      r[3],
        scheduledDate: r[4],
        frequency:     r[5],
        assignedTo:    r[6],
        status:        r[7],
        completedDate: r[8],
        technician:    r[9],
        remark:        r[10],
      }));
  } catch (e) {
    return [];
  }
}

function savePMSchedule(data, callerUsername = '') {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = getSheetOrCreate(
      ss, 'PM',
      ['PM_ID','Part Name','Part No.','Customer','Scheduled Date',
       'Frequency','Assigned To','Status','Completed Date','Technician','Remark'],
      { bg: '#1e293b', color: '#ffffff' }
    );

    const pmId    = 'PM-' + Utilities.formatDate(new Date(), 'GMT+7', 'yyyyMMdd')
                  + '-' + String(sheet.getLastRow()).padStart(3, '0');
    const nextRow = sheet.getLastRow() + 1;

    sheet.getRange(nextRow, 1, 1, PM_COLS).setValues([[
      pmId,
      sanitize(data.partName,      200),
      sanitize(data.partNo,        100),
      sanitize(data.customer,      200),
      sanitize(data.scheduledDate  || ''),
      sanitize(data.frequency      || 'Monthly', 50),
      sanitize(data.assignedTo,    100),
      'Pending', '', '',
      sanitize(data.remark,        500),
    ]]);

    saveSystemLog({
      username: callerUsername || sanitize(data.assignedTo || ''),
      name:     sanitize(data.assignedTo || ''),
      role:     'technician',
      action:   'PM_CREATE',
      target:   pmId,
      detail:   `Part: ${sanitize(data.partName)} | Scheduled: ${sanitize(data.scheduledDate)}`,
    });

    return { success: true, pmId };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

function savePMChecklist(data) {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('PM');
    if (!sheet) return { success: false, message: 'ไม่พบ Sheet PM' };

    const rowNum = parseInt(data.rowId, 10);
    const row    = sheet.getRange(rowNum, 1, 1, PM_COLS).getValues()[0];
    row[7]  = 'Completed';
    row[8]  = Utilities.formatDate(new Date(), 'GMT+7', 'dd/MM/yyyy');
    row[9]  = sanitize(data.technician || '', 100);
    row[10] = sanitize(data.remark     || '', 500);
    sheet.getRange(rowNum, 1, 1, PM_COLS).setValues([row]);

    const clSheet = getSheetOrCreate(
      ss, 'PM_Checklist',
      ['Timestamp','PM_ID','Technician','Item','Result','Note'],
      { bg: '#1e293b', color: '#ffffff' }
    );

    const ts     = Utilities.formatDate(new Date(), 'GMT+7', 'dd/MM/yyyy HH:mm');
    const clRows = (data.checklist || []).map(item => [
      ts,
      sanitize(data.pmId        || '', 50),
      sanitize(data.technician  || '', 100),
      sanitize(item.label       || '', 200),
      sanitize(item.result      || '', 50),
      sanitize(item.note        || '', 500),
    ]);

    if (clRows.length > 0) {
      clSheet.getRange(clSheet.getLastRow() + 1, 1, clRows.length, 6).setValues(clRows);
    }

    saveSystemLog({
      username: sanitize(data.technician || ''),
      name:     sanitize(data.technician || ''),
      role:     'technician',
      action:   'PM_COMPLETE',
      target:   sanitize(data.pmId || ''),
      detail:   `Technician: ${sanitize(data.technician || '')}`,
    });

    return { success: true };
  } catch (e) {
    return { success: false, message: e.toString() };
  }
}

// ================================================================
// saveSystemLog
// ================================================================
function saveSystemLog(data) {
  try {
    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('SystemLog') || ss.insertSheet('SystemLog');

    if (sheet.getLastRow() === 0) {
      sheet.getRange(1, 1, 1, 7)
           .setValues([['Timestamp','Username','Name','Role','Action','Target','Detail']])
           .setFontWeight('bold')
           .setBackground('#0f172a')
           .setFontColor('#ffffff');
      sheet.setFrozenRows(1);
      sheet.setColumnWidths(1, 7, 160);
    }

    const nextRow = sheet.getLastRow() + 1;
    sheet.getRange(nextRow, 1, 1, 7).setValues([[
      Utilities.formatDate(new Date(), 'GMT+7', 'dd/MM/yyyy HH:mm:ss'),
      sanitize(data.username || '', 100),
      sanitize(data.name     || '', 100),
      sanitize(data.role     || '', 50),
      sanitize(data.action   || '', 50),
      sanitize(data.target   || '', 200),
      sanitize(data.detail   || '', 500),
    ]]);

  } catch (e) {
    console.error('saveSystemLog Error: ' + e.toString());
  }
}

// ================================================================
// cleanOldSystemLog
// [FIX-5] เปลี่ยนจาก break-early → collect all expired row indices
//         แล้ว delete แบบ batch เดียว รองรับ log ที่ไม่เรียงลำดับเวลา
// ================================================================
function cleanOldSystemLog() {
  const ss    = SpreadsheetApp.getActiveSpreadsheet();
  const sheet = ss.getSheetByName('SystemLog');
  if (!sheet || sheet.getLastRow() <= 1) return;

  const KEEP_ROWS  = 500;
  const MAX_AGE_MS = 90 * 24 * 60 * 60 * 1000;
  const now        = new Date();

  const data = sheet.getRange(2, 1, sheet.getLastRow() - 1, 1).getValues();

  // [FIX-5] เก็บ index ของทุก row ที่เก่าเกินกำหนด แทนการ break ทันที
  // เหตุผล: log อาจไม่ได้เรียงลำดับเวลาเสมอไป (เช่น import, backfill)
  const expiredIndices = [];

  for (let i = 0; i < data.length; i++) {
    const raw = data[i][0];
    let ts;

    if (raw instanceof Date) {
      ts = raw;
    } else {
      const str = String(raw || '').trim();
      const m   = str.match(/^(\d{2})\/(\d{2})\/(\d{4})\s+(\d{2}:\d{2}(:\d{2})?)$/);
      if (m) {
        ts = new Date(`${m[3]}-${m[2]}-${m[1]}T${m[4]}`);
      } else {
        ts = new Date(str);
      }
    }

    if (!ts || isNaN(ts.getTime())) continue;

    if ((now - ts) > MAX_AGE_MS) {
      expiredIndices.push(i + 2); // +2 เพราะ header row = 1, data เริ่มที่ 2
    }
  }

  // [FIX-5] Delete จากล่างขึ้นบนเพื่อไม่ให้ row index เลื่อน
  if (expiredIndices.length > 0) {
    for (let i = expiredIndices.length - 1; i >= 0; i--) {
      sheet.deleteRow(expiredIndices[i]);
    }
  }

  // ถ้า log ยังมีมากกว่า KEEP_ROWS ให้ตัดแถวเก่าที่สุดทิ้ง
  const remainingRows = sheet.getLastRow() - 1;
  if (remainingRows > KEEP_ROWS) {
    sheet.deleteRows(2, remainingRows - KEEP_ROWS);
  }
}

// ================================================================
// setupTriggers — เรียกครั้งเดียวจาก Apps Script Editor
// ================================================================
function setupTriggers() {
  ScriptApp.getProjectTriggers().forEach(trigger => {
    if (trigger.getHandlerFunction() === 'cleanOldSystemLog') {
      ScriptApp.deleteTrigger(trigger);
    }
  });

  ScriptApp.newTrigger('cleanOldSystemLog')
    .timeBased()
    .everyDays(1)
    .atHour(2)
    .create();

  console.info('setupTriggers: cleanOldSystemLog trigger สร้างสำเร็จ');
}

// ================================================================
// getMonthlyReportData
// ================================================================
function getMonthlyReportData(params) {
  try {
    if (!params || typeof params !== 'object') {
      return { error: 'params is required: { month, year }' };
    }

    const ss    = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName('Repairs');
    if (!sheet) {
      return { month: params.month, year: params.year, rows: [] };
    }

    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return { month: params.month, year: params.year, rows: [] };

    const data = sheet.getRange(2, 1, lastRow - 1, TOTAL_COLS).getDisplayValues();

    let targetMonth = String(params.month || '').padStart(2, '0');
    let targetYear  = String(params.year  || '');

    if (parseInt(targetYear, 10) > 2500) {
      targetYear = String(parseInt(targetYear, 10) - 543);
    }

    const rows = [];

    data.forEach(row => {
      const id = String(row[COL.id] || '').trim();
      if (!id) return;

      const dateStr = String(row[COL.date] || '').trim();
      if (!dateStr) return;

      let rowMonth = '';
      let rowYear  = '';

      if (dateStr.includes('/')) {
        const p = dateStr.split('/');
        rowMonth = p[1] ? p[1].padStart(2, '0') : '';
        rowYear  = p[2] ? String(p[2]).slice(0, 4) : '';
      } else if (dateStr.includes('-')) {
        const p = dateStr.split('-');
        rowYear  = p[0];
        rowMonth = p[1] ? p[1].padStart(2, '0') : '';
      }

      if (parseInt(rowYear, 10) > 2500) {
        rowYear = String(parseInt(rowYear, 10) - 543);
      }

      if (rowMonth !== targetMonth || rowYear !== targetYear) return;

      rows.push({
        date:     dateStr,
        partName: String(row[COL.partName] || '').trim(),
        partNo:   String(row[COL.partNo]   || '').trim(),
        model:    String(row[COL.model]    || '').trim(),
        detail:   String(row[COL.problem]  || '').trim(),
        urgency:  String(row[COL.urgency]  || 'ปกติ').trim(),
        status:   calculateStatus(row),
        id,
      });
    });

    return { month: targetMonth, year: targetYear, rows };

  } catch (e) {
    console.error('getMonthlyReportData Error: ' + e.toString());
    return { error: e.toString() };
  }
}

// ================================================================
// getRepairsByPartName
// ================================================================
function getRepairsByPartName(partName, partNo) {
  try {
    const ss      = SpreadsheetApp.getActiveSpreadsheet();
    const sheet   = ss.getSheetByName('Repairs');
    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return [];

    const data = sheet.getRange(2, 1, lastRow - 1, TOTAL_COLS).getDisplayValues();

    const clean = (val) => {
      const str = val ? String(val).trim() : '';
      return str === '-' ? '' : str;
    };

    return data
      .filter(row => {
        const pName = clean(row[COL.partName]);
        const pNo   = clean(row[COL.partNo]);
        return pName === partName && (!partNo || pNo === partNo);
      })
      .map((row) => ({
        id:           clean(row[COL.id]),
        partName:     clean(row[COL.partName]),
        partNo:       clean(row[COL.partNo]),
        date:         clean(row[COL.date]),
        problem:      clean(row[COL.problem]),
        repairDetail: clean(row[COL.repairDetail]),
        operator:     clean(row[COL.operator]),
        repairDate:   clean(row[COL.repairDate]),
        status:       calculateStatus(row),
        urgency:      clean(row[COL.urgency]) || 'ปกติ',
      }))
      .reverse();

  } catch (e) {
    console.error('getRepairsByPartName Error: ' + e.toString());
    return [];
  }
}