/*
 * main.js
 *
 * This module implements the core logic for the Vault Gallery PWA.  It
 * manages password setup and verification, encryption/decryption of
 * imported media, shuffling and scheduling of daily items, and the
 * minimal UI required to present the controlled one‑way viewing
 * experience.  All data lives entirely in the browser via
 * IndexedDB/OPFS and the Web Crypto API is used to ensure that stored
 * files cannot be read without the correct password.  No network
 * requests are made by this module other than the initial page load
 * and service worker registration.
 */

(() => {
  // Database parameters
  const DB_NAME = 'vaultGalleryDB';
  const DB_VERSION = 1;
  const SETTINGS_STORE = 'settings';
  const FILES_STORE = 'files';
  const STATE_STORE = 'state';

  // Application state variables
  let db;
  let encryptionKey = null; // AES‑GCM CryptoKey derived from the user's password
  let passwordEntry = null; // object containing salt, iterations and hash
  let appState = null;      // object describing shuffle and daily scheduling

  // Root container
  const app = document.getElementById('app');

  /** Utility: convert ArrayBuffer or Uint8Array to base64 string */
  function bufToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  /** Utility: convert base64 string to Uint8Array */
  function base64ToBuf(base64) {
    const binary = atob(base64);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  /**
   * Open (and upgrade if necessary) the IndexedDB used for settings,
   * encrypted files and application state.
   */
  function openDatabase() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = event => {
        const db = event.target.result;
        // settings: { key: string, value: any }
        if (!db.objectStoreNames.contains(SETTINGS_STORE)) {
          db.createObjectStore(SETTINGS_STORE, { keyPath: 'key' });
        }
        // files: { id: autoIncrement, name: string, type: string,
        //          iv: base64 string, data: ArrayBuffer, dateAdded: number }
        if (!db.objectStoreNames.contains(FILES_STORE)) {
          db.createObjectStore(FILES_STORE, { keyPath: 'id', autoIncrement: true });
        }
        // state: { key: string, value: any }
        if (!db.objectStoreNames.contains(STATE_STORE)) {
          db.createObjectStore(STATE_STORE, { keyPath: 'key' });
        }
      };
      request.onsuccess = () => {
        resolve(request.result);
      };
      request.onerror = () => {
        reject(request.error);
      };
    });
  }

  /**
   * Retrieve a single value from the settings store.
   * @param {string} key
   */
  function getSetting(key) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(SETTINGS_STORE, 'readonly');
      const store = tx.objectStore(SETTINGS_STORE);
      const request = store.get(key);
      request.onsuccess = () => {
        if (request.result) {
          resolve(request.result.value);
        } else {
          resolve(undefined);
        }
      };
      request.onerror = () => reject(request.error);
    });
  }

  /**
   * Store a key/value pair in the settings store.
   * @param {string} key
   * @param {any} value
   */
  function setSetting(key, value) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(SETTINGS_STORE, 'readwrite');
      const store = tx.objectStore(SETTINGS_STORE);
      store.put({ key, value });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /**
   * Retrieve the entire application state object.  Returns null if no
   * state has been stored yet.
   */
  function getAppState() {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STATE_STORE, 'readonly');
      const store = tx.objectStore(STATE_STORE);
      const request = store.get('appState');
      request.onsuccess = () => {
        if (request.result) {
          resolve(request.result.value);
        } else {
          resolve(null);
        }
      };
      request.onerror = () => reject(request.error);
    });
  }

  /**
   * Persist the application state object to the database.
   * @param {object} value
   */
  function setAppState(value) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STATE_STORE, 'readwrite');
      const store = tx.objectStore(STATE_STORE);
      store.put({ key: 'appState', value });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  /**
   * Retrieve all file IDs stored in the vault.  Returns an array of
   * numbers.  The order is arbitrary but stable for the current
   * transaction.
   */
  function getAllFileIds() {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(FILES_STORE, 'readonly');
      const store = tx.objectStore(FILES_STORE);
      const ids = [];
      const req = store.openCursor();
      req.onsuccess = event => {
        const cursor = event.target.result;
        if (cursor) {
          ids.push(cursor.value.id);
          cursor.continue();
        } else {
          resolve(ids);
        }
      };
      req.onerror = () => reject(req.error);
    });
  }

  /**
   * Retrieve a single file record (encrypted) by ID.
   * @param {number} id
   */
  function getFileRecord(id) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(FILES_STORE, 'readonly');
      const store = tx.objectStore(FILES_STORE);
      const request = store.get(id);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  /**
   * Add an encrypted file record to the store.  Returns the new record's ID.
   * The object must contain fields: name, type, iv (base64), data (ArrayBuffer), dateAdded (number).
   */
  function addFileRecord(record) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(FILES_STORE, 'readwrite');
      const store = tx.objectStore(FILES_STORE);
      const request = store.add(record);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  /**
   * Remove a file record from the store by ID.
   * Returns a promise that resolves when the deletion is complete.
   */
  function deleteFileRecord(id) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(FILES_STORE, 'readwrite');
      const store = tx.objectStore(FILES_STORE);
      const request = store.delete(id);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
    });
  }

  /**
   * Derive an AES‑GCM CryptoKey and a password hash from the provided
   * password and stored parameters.  The same salt and iterations are
   * used for both operations.  The password hash is the raw bytes of
   * the derived key, exported and base64 encoded so it can be stored
   * for later verification without revealing the actual password.
   *
   * @param {string} password
   * @param {Uint8Array} salt
   * @param {number} iterations
   * @returns {Promise<{key: CryptoKey, hash: string}>}
   */
  async function deriveKeyAndHash(password, salt, iterations) {
    const enc = new TextEncoder();
    const pwBuf = enc.encode(password);
    const keyMaterial = await crypto.subtle.importKey('raw', pwBuf, { name: 'PBKDF2' }, false, ['deriveKey', 'deriveBits']);
    const key = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    const raw = await crypto.subtle.exportKey('raw', key);
    const hash = bufToBase64(raw);
    return { key, hash };
  }

  /**
   * Encrypt an ArrayBuffer with the given CryptoKey using AES‑GCM.
   * A random 12‑byte IV is generated for each encryption.  Returns an
   * object with cipher (ArrayBuffer) and iv (Uint8Array).
   *
   * @param {CryptoKey} key
   * @param {ArrayBuffer} data
   */
  async function encryptData(key, data) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
    return { cipher, iv };
  }

  /**
   * Decrypt an ArrayBuffer with the given CryptoKey and IV using AES‑GCM.
   * Returns an ArrayBuffer with the plaintext.
   *
   * @param {CryptoKey} key
   * @param {ArrayBuffer} cipher
   * @param {Uint8Array} iv
   */
  async function decryptData(key, cipher, iv) {
    return await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  }

  /**
   * Shuffle an array using a cryptographically secure random number
   * generator.  Returns a new array with the same elements in random
   * order.  We copy the original array to avoid mutating it.  The
   * algorithm uses the Fisher–Yates shuffle.
   *
   * @param {Array} arr
   */
  function shuffleArray(arr) {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      // Generate a random integer between 0 and i inclusive
      const randBytes = new Uint32Array(1);
      crypto.getRandomValues(randBytes);
      const j = Math.floor((randBytes[0] / 0xffffffff) * (i + 1));
      const tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy;
  }

  /**
   * Compute the timestamp (in milliseconds since epoch) of the next
   * 07:00:00 local time following the provided timestamp.  If the
   * current time is before 07:00, the expiry is today at 07:00; otherwise
   * it is tomorrow at 07:00.  This function enforces the daily
   * rotation requirement.
   *
   * @param {number} ms
   */
  function computeNext7AM(ms) {
    const now = new Date(ms);
    const expiry = new Date(now);
    expiry.setHours(7, 0, 0, 0);
    if (now.getHours() >= 7) {
      expiry.setDate(expiry.getDate() + 1);
    }
    return expiry.getTime();
  }

  /**
   * Ensure that the app state has a current shuffle and daily window.
   * This function loads the existing state from the database (if
   * necessary) and updates it for the current time.  It detects
   * backward time changes and refuses to shorten the expiry in such
   * cases.  It also creates a new shuffle when all items have been
   * viewed.  The updated state is persisted back to the database.
   */
  async function ensureDailyState() {
    if (!appState) {
      appState = await getAppState();
    }
    const now = Date.now();
    const lastAccess = appState?.lastAccess || 0;
    // If the clock has been set backwards, we clamp to the last
    // recorded time to avoid resetting the daily window prematurely.
    const effectiveNow = now < lastAccess ? lastAccess : now;

    // If there is no state or the cycle order is empty, generate a new shuffle
    const fileIds = await getAllFileIds();
    if (!appState || !Array.isArray(appState.cycleOrder) || appState.cycleOrder.length === 0) {
      const order = shuffleArray(fileIds);
      appState = {
        cycleOrder: order,
        currentIndex: 0,
        dailyStartIndex: 0,
        dailyExpiry: computeNext7AM(effectiveNow),
        lastAccess: effectiveNow
      };
      await setAppState(appState);
      return;
    }

    // Remove any file IDs from the order that no longer exist (e.g. deleted)
    const validIds = new Set(fileIds);
    appState.cycleOrder = appState.cycleOrder.filter(id => validIds.has(id));
    // If currentIndex exceeds length due to deletion, clamp to end
    if (appState.currentIndex > appState.cycleOrder.length) {
      appState.currentIndex = appState.cycleOrder.length;
    }

    // If we've reached the end of the cycle, start a new shuffle
    if (appState.currentIndex >= appState.cycleOrder.length) {
      const newOrder = shuffleArray(fileIds);
      appState.cycleOrder = newOrder;
      appState.currentIndex = 0;
    }

    // Determine whether the daily window has expired.  If so, set the
    // start index to the current index and compute a new expiry.
    if (!appState.dailyExpiry || effectiveNow >= appState.dailyExpiry ||
        appState.dailyStartIndex === undefined) {
      appState.dailyStartIndex = appState.currentIndex;
      appState.dailyExpiry = computeNext7AM(effectiveNow);
    }

    // Record last access time
    appState.lastAccess = effectiveNow;
    await setAppState(appState);
  }

  /**
   * Return the number of items remaining to be shown today.  When
   * ``ensureDailyState`` has been called, ``dailyStartIndex`` points
   * to the first item for the day and ``currentIndex`` points to the
   * next item to display.  At most seven items can be viewed per day.
   */
  function itemsLeftToday() {
    if (!appState) return 0;
    const dailyMax = appState.dailyStartIndex + 7;
    return Math.max(0, Math.min(dailyMax, appState.cycleOrder.length) - appState.currentIndex);
  }

  /**
   * Populates the root container with a new screen.  This helper clears
   * any existing children and appends the provided element.  By
   * encapsulating DOM operations here we can more easily enforce the
   * single screen model required to prevent back navigation.
   *
   * @param {HTMLElement} el
   */
  function showScreen(el) {
    while (app.firstChild) app.removeChild(app.firstChild);
    app.appendChild(el);
    // For every screen change, push a new history state so the back
    // button cannot be used to revisit older screens.  We rely on a
    // global popstate handler to force navigation forward.
    try {
      history.pushState({}, '');
    } catch (_) {
      // Some browsers may throw if navigation occurs during load.
    }
  }

  /**
   * Render the initial password setup screen.  This is shown only
   * when no password has been configured previously.  The user is
   * prompted for a password and confirmation; the salt and iterations
   * are generated automatically and persisted.  After setup the app
   * transitions directly to the import or home screen.
   */
  function showSetupScreen() {
    const screen = document.createElement('div');
    screen.className = 'screen';
    const title = document.createElement('h2');
    title.textContent = 'تنظیم رمز عبور';
    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.placeholder = 'رمز عبور را وارد کنید';
    const pwConfirm = document.createElement('input');
    pwConfirm.type = 'password';
    pwConfirm.placeholder = 'تکرار رمز عبور';
    const message = document.createElement('div');
    const button = document.createElement('button');
    button.textContent = 'ثبت رمز عبور';
    button.onclick = async () => {
      const pw = pwInput.value.trim();
      const confirmPw = pwConfirm.value.trim();
      message.className = '';
      message.textContent = '';
      if (!pw || !confirmPw) {
        message.className = 'error';
        message.textContent = 'لطفاً هر دو فیلد را پر کنید.';
        return;
      }
      if (pw !== confirmPw) {
        message.className = 'error';
        message.textContent = 'رمزها یکسان نیستند.';
        return;
      }
      // Generate salt and derive key/hash
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iterations = 150000;
      message.textContent = 'در حال پردازش...';
      button.disabled = true;
      try {
        const { key, hash } = await deriveKeyAndHash(pw, salt, iterations);
        encryptionKey = key;
        passwordEntry = { salt: bufToBase64(salt.buffer), iterations: iterations, hash };
        await setSetting('password', passwordEntry);
        message.className = 'success';
        message.textContent = 'رمز ذخیره شد.';
        // Initialise empty state
        appState = null;
        await ensureDailyState();
        // Continue to home
        showHomeScreen();
      } catch (err) {
        console.error(err);
        message.className = 'error';
        message.textContent = 'خطا در ایجاد رمز';
      } finally {
        button.disabled = false;
      }
    };
    screen.appendChild(title);
    screen.appendChild(pwInput);
    screen.appendChild(pwConfirm);
    screen.appendChild(button);
    screen.appendChild(message);
    showScreen(screen);
  }

  /**
   * Render the login screen.  The user enters their password which
   * is verified against the stored hash.  On success, the derived
   * encryption key is stored in memory and the app transitions to
   * the home screen.  On failure, an error is displayed but no
   * further information is leaked.
   */
  function showLoginScreen() {
    const screen = document.createElement('div');
    screen.className = 'screen';
    const title = document.createElement('h2');
    title.textContent = 'ورود به گالری';
    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.placeholder = 'رمز عبور';
    const message = document.createElement('div');
    const button = document.createElement('button');
    button.textContent = 'ورود';
    button.onclick = async () => {
      const pw = pwInput.value.trim();
      message.className = '';
      message.textContent = '';
      if (!pw) {
        message.className = 'error';
        message.textContent = 'رمز را وارد کنید.';
        return;
      }
      button.disabled = true;
      message.textContent = 'در حال بررسی...';
      try {
        // Retrieve stored salt/iterations/hash
        const entry = await getSetting('password');
        if (!entry) {
          message.className = 'error';
          message.textContent = 'خطای داخلی: رمز یافت نشد.';
          return;
        }
        const saltBuf = base64ToBuf(entry.salt);
        const { key, hash } = await deriveKeyAndHash(pw, new Uint8Array(saltBuf), entry.iterations);
        if (hash === entry.hash) {
          encryptionKey = key;
          passwordEntry = entry;
          // Load state and proceed
          appState = await getAppState();
          await ensureDailyState();
          showHomeScreen();
        } else {
          message.className = 'error';
          message.textContent = 'رمز اشتباه است.';
        }
      } catch (err) {
        console.error(err);
        message.className = 'error';
        message.textContent = 'خطا در ورود.';
      } finally {
        button.disabled = false;
      }
    };
    screen.appendChild(title);
    screen.appendChild(pwInput);
    screen.appendChild(button);
    screen.appendChild(message);
    showScreen(screen);
  }

  /**
   * Render the home screen.  This screen allows the user to start
   * viewing today's items or import new media.  It also informs the
   * user how many items remain today.  If there are no files in the
   * vault the import screen is shown immediately.
   */
  async function showHomeScreen() {
    // Check if there are any encrypted files in the vault
    const fileIds = await getAllFileIds();
    if (fileIds.length === 0) {
      showImportScreen(true);
      return;
    }
    await ensureDailyState();
    const screen = document.createElement('div');
    screen.className = 'screen';
    const title = document.createElement('h2');
    title.textContent = 'گالری امن';
    const info = document.createElement('div');
    info.style.marginTop = '1rem';
    const remaining = itemsLeftToday();
    info.textContent = remaining > 0
      ? `تعداد آیتم‌های قابل مشاهده امروز: ${remaining}`
      : 'امروز همه آیتم‌ها نمایش داده شده‌اند.';
    const viewBtn = document.createElement('button');
    viewBtn.textContent = 'مشاهده موارد امروز';
    viewBtn.disabled = remaining === 0;
    viewBtn.onclick = () => {
      showDailyView();
    };
    const importBtn = document.createElement('button');
    importBtn.textContent = 'وارد کردن فایل‌ها';
    importBtn.onclick = () => {
      showImportScreen(false);
    };
    screen.appendChild(title);
    screen.appendChild(info);
    screen.appendChild(viewBtn);
    screen.appendChild(importBtn);
    showScreen(screen);
  }

  /**
   * Render the import screen.  Allows the user to select one or more
   * files and import them into the encrypted vault.  After import the
   * function optionally prompts for deletion of the original sources
   * but does not perform deletion automatically due to browser
   * limitations.  Once import completes a new shuffle is generated
   * and the state is reset to ensure the newly added files appear in
   * subsequent sessions.
   *
   * @param {boolean} firstTime If true the import screen appears as part of first run
   */
  function showImportScreen(firstTime) {
    const screen = document.createElement('div');
    screen.className = 'screen';
    const title = document.createElement('h2');
    title.textContent = firstTime ? 'وارد کردن فایل‌های اولیه' : 'افزودن فایل‌ها';
    const fileInput = document.createElement('input');
    fileInput.type = 'file';
    fileInput.multiple = true;
    fileInput.accept = 'image/*,video/*';
    const message = document.createElement('div');
    const importBtn = document.createElement('button');
    importBtn.textContent = 'شروع وارد کردن';
    importBtn.onclick = async () => {
      const files = Array.from(fileInput.files || []);
      message.className = '';
      message.textContent = '';
      if (files.length === 0) {
        message.className = 'error';
        message.textContent = 'هیچ فایلی انتخاب نشده است.';
        return;
      }
      importBtn.disabled = true;
      message.textContent = 'در حال خواندن و رمزگذاری...';
      let imported = 0;
      try {
        for (const file of files) {
          const arrayBuf = await file.arrayBuffer();
          const { cipher, iv } = await encryptData(encryptionKey, arrayBuf);
          const record = {
            name: file.name,
            type: file.type,
            iv: bufToBase64(iv.buffer),
            data: cipher,
            dateAdded: Date.now()
          };
          await addFileRecord(record);
          imported++;
        }
        message.className = 'success';
        message.textContent = `${imported} فایل وارد شد.`;
        // Reset app state so that newly imported files take effect
        appState = null;
        await ensureDailyState();
      } catch (err) {
        console.error(err);
        message.className = 'error';
        message.textContent = 'خطا در وارد کردن فایل‌ها.';
      } finally {
        importBtn.disabled = false;
      }
    };
    const backBtn = document.createElement('button');
    backBtn.textContent = 'بازگشت';
    backBtn.onclick = () => {
      if (firstTime) {
        // If first time and user hits back without importing, go back to login/home
        showHomeScreen();
      } else {
        showHomeScreen();
      }
    };
    screen.appendChild(title);
    screen.appendChild(fileInput);
    screen.appendChild(importBtn);
    screen.appendChild(backBtn);
    screen.appendChild(message);
    showScreen(screen);
  }

  /**
   * Render the viewer for today's items.  This function loads the
   * current item from the state and displays it.  Navigation is
   * strictly forward only; there is no back button.  A delete button
   * permanently removes the current item from the vault and resets
   * the shuffle.  When all items for the day have been viewed the
   * user is returned to the home screen.
   */
  async function showDailyView() {
    await ensureDailyState();
    const remaining = itemsLeftToday();
    if (remaining === 0) {
      // All items for today shown
      showHomeScreen();
      return;
    }
    const index = appState.currentIndex;
    const fileId = appState.cycleOrder[index];
    // Load encrypted record
    const record = await getFileRecord(fileId);
    if (!record) {
      // File missing (possibly deleted); skip to next
      appState.currentIndex++;
      await setAppState(appState);
      showDailyView();
      return;
    }
    // Decrypt
    let plainBuffer;
    try {
      const iv = new Uint8Array(base64ToBuf(record.iv));
      plainBuffer = await decryptData(encryptionKey, record.data, iv);
    } catch (err) {
      console.error('Decryption failed', err);
      // Do not reveal details to the user
      const errorScreen = document.createElement('div');
      errorScreen.className = 'screen';
      const msg = document.createElement('div');
      msg.className = 'error';
      msg.textContent = 'خطا در خواندن فایل.';
      const backBtn = document.createElement('button');
      backBtn.textContent = 'بازگشت';
      backBtn.onclick = () => showHomeScreen();
      errorScreen.appendChild(msg);
      errorScreen.appendChild(backBtn);
      showScreen(errorScreen);
      return;
    }
    // Create viewer element
    const viewerScreen = document.createElement('div');
    viewerScreen.className = 'screen';
    const header = document.createElement('div');
    header.textContent = `آیتم باقی‌مانده از امروز: ${remaining}`;
    viewerScreen.appendChild(header);
    const container = document.createElement('div');
    container.className = 'viewer';
    // Determine if file is image or video
    let element;
    if (record.type && record.type.startsWith('video')) {
      element = document.createElement('video');
      element.controls = true;
    } else {
      element = document.createElement('img');
    }
    // Convert decrypted data to blob
    const blob = new Blob([plainBuffer], { type: record.type || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    element.src = url;
    container.appendChild(element);
    viewerScreen.appendChild(container);
    // Navigation buttons
    const nav = document.createElement('div');
    nav.className = 'nav-buttons';
    // Next button
    const nextBtn = document.createElement('button');
    nextBtn.textContent = 'بعدی';
    nextBtn.onclick = async () => {
      // Advance current index and update state
      appState.currentIndex++;
      appState.lastAccess = Date.now();
      await setAppState(appState);
      // Clean up blob
      URL.revokeObjectURL(url);
      showDailyView();
    };
    nav.appendChild(nextBtn);
    // Delete button
    const delBtn = document.createElement('button');
    delBtn.textContent = 'حذف';
    delBtn.onclick = async () => {
      const confirmDelete = confirm('آیا مطمئن هستید که می‌خواهید این فایل را حذف کنید؟ این عملیات بازگشت‌ناپذیر است.');
      if (!confirmDelete) return;
      // Remove from DB
      await deleteFileRecord(fileId);
      // Reset state so that deleted file is removed and shuffle resets
      appState = null;
      await ensureDailyState();
      // Revoke blob
      URL.revokeObjectURL(url);
      showHomeScreen();
    };
    nav.appendChild(delBtn);
    viewerScreen.appendChild(nav);
    showScreen(viewerScreen);
    // Clean up memory when the element is removed
    element.onloadeddata = element.onload = () => {
      // release memory once loaded, but we still keep blob while displayed
    };
  }

  /**
   * Initialise the application once the DOM has loaded.  This sets
   * up the database, installs a popstate handler to disable back
   * navigation and then renders either the setup or login screen
   * depending on whether a password has already been saved.
   */
  document.addEventListener('DOMContentLoaded', async () => {
    try {
      db = await openDatabase();
    } catch (err) {
      console.error('Failed to open DB:', err);
      const errorScreen = document.createElement('div');
      errorScreen.className = 'screen';
      const msg = document.createElement('div');
      msg.className = 'error';
      msg.textContent = 'خطا در دسترسی به پایگاه داده.';
      errorScreen.appendChild(msg);
      showScreen(errorScreen);
      return;
    }
    // Prevent navigating back to previous screens
    history.replaceState({}, '');
    window.addEventListener('popstate', () => {
      // When user attempts to go back, immediately push forward again
      history.go(1);
    });
    // Load password settings and determine which screen to show
    const entry = await getSetting('password');
    if (!entry) {
      showSetupScreen();
    } else {
      showLoginScreen();
    }
  });
})();