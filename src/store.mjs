import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { applicationDefault, getApps, initializeApp } from "firebase-admin/app";
import { FieldValue, getFirestore } from "firebase-admin/firestore";
import { FIREBASE_CONFIG_FILE } from "./config.mjs";

const DEFAULT_STATE = {
  usedTxs: {},
  usedAuthorizations: {},
  orders: {},
  downloads: {},
  metrics: {
    startedAt: new Date().toISOString(),
    demoCalls: 0,
    challengesIssued: 0,
    paidApiCalls: 0,
    paidApiFailedSettlements: 0,
    storeOrdersCreated: 0,
    storeOrdersPaid: 0,
    verifiedReceipts: [],
  },
};

function readFirebaseConfig(configPath = FIREBASE_CONFIG_FILE) {
  if (!fs.existsSync(configPath)) return null;
  try {
    const cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
    return cfg && cfg.projectId && cfg.firestoreDatabaseId ? cfg : null;
  } catch {
    return null;
  }
}

export class AppStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.mode = "json";
    this.state = structuredClone(DEFAULT_STATE);
    this._load();
  }

  _load() {
    try {
      if (this.filePath && fs.existsSync(this.filePath)) {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
        this.state = {
          ...structuredClone(DEFAULT_STATE),
          ...parsed,
          metrics: { ...structuredClone(DEFAULT_STATE.metrics), ...(parsed.metrics || {}) },
        };
      }
    } catch {
      this.state = structuredClone(DEFAULT_STATE);
    }
  }

  _save() {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
    fs.renameSync(tmp, this.filePath);
  }

  async isTxUsed(chain, txHash) {
    return Boolean(this.state.usedTxs[`${chain.toLowerCase()}:${txHash.toLowerCase()}`]);
  }

  async consumeTx(chain, txHash, meta) {
    const key = `${chain.toLowerCase()}:${txHash.toLowerCase()}`;
    if (this.state.usedTxs[key]) return false;
    this.state.usedTxs[key] = { ...meta, consumedAt: Math.floor(Date.now() / 1000) };
    this._save();
    return true;
  }

  async isAuthUsed(authKey) {
    return Boolean(this.state.usedAuthorizations[authKey]);
  }

  async consumeAuth(authKey, meta) {
    if (this.state.usedAuthorizations[authKey]) return false;
    this.state.usedAuthorizations[authKey] = { ...meta, consumedAt: Math.floor(Date.now() / 1000) };
    this._save();
    return true;
  }

  async recordMetric(field, amount = 1) {
    this.state.metrics[field] = (this.state.metrics[field] || 0) + amount;
    this._save();
  }

  async recordReceipt(receipt) {
    this.state.metrics.verifiedReceipts.unshift({
      ...receipt,
      recordedAt: new Date().toISOString(),
    });
    if (this.state.metrics.verifiedReceipts.length > 200) {
      this.state.metrics.verifiedReceipts.length = 200;
    }
    this._save();
  }

  async createOrder({ productId, chain, tokenSymbol, tokenAddress, decimals, baseAmountUsd, expectedAmountRaw, expectedAmountDisplay, payTo, ttlSeconds = 3600 }) {
    const now = Math.floor(Date.now() / 1000);
    const orderId = `ord_${crypto.randomBytes(6).toString("hex")}`;
    const order = {
      orderId,
      productId,
      chain,
      tokenSymbol,
      tokenAddress,
      decimals,
      baseAmountUsd,
      expectedAmountRaw: expectedAmountRaw.toString(),
      expectedAmountDisplay,
      payTo,
      status: "pending",
      createdAt: now,
      expiresAt: now + ttlSeconds,
      txHash: null,
      payer: null,
      downloadToken: null,
      paidAt: null,
    };
    this.state.orders[orderId] = order;
    this.state.metrics.storeOrdersCreated = (this.state.metrics.storeOrdersCreated || 0) + 1;
    this._save();
    return order;
  }

  async getOrder(orderId) {
    return this.state.orders[orderId] || null;
  }

  async markOrderPaid(orderId, { txHash, payer, amountRaw, blockNumber, blockTimestamp }) {
    const order = this.state.orders[orderId];
    if (!order || order.status === "paid") return null;
    const downloadToken = `dl_${crypto.randomBytes(18).toString("hex")}`;
    const now = Math.floor(Date.now() / 1000);
    order.status = "paid";
    order.txHash = txHash.toLowerCase();
    order.payer = payer ? payer.toLowerCase() : "";
    order.paidAmountRaw = amountRaw.toString();
    order.blockNumber = blockNumber;
    order.blockTimestamp = blockTimestamp;
    order.paidAt = now;
    order.downloadToken = downloadToken;

    this.state.downloads[downloadToken] = {
      token: downloadToken,
      orderId,
      productId: order.productId,
      createdAt: now,
      expiresAt: now + 7 * 86400,
      downloadCount: 0,
      maxDownloads: 10,
    };
    this.state.metrics.storeOrdersPaid = (this.state.metrics.storeOrdersPaid || 0) + 1;
    await this.recordReceipt({
      kind: "store_order",
      orderId,
      productId: order.productId,
      chain: order.chain,
      tokenSymbol: order.tokenSymbol,
      amountRaw: amountRaw.toString(),
      txHash: order.txHash,
      payer: order.payer,
    });
    return order;
  }

  async consumeDownloadToken(token) {
    const entry = this.state.downloads[token];
    if (!entry) return { ok: false, reason: "invalid_download_token" };
    const now = Math.floor(Date.now() / 1000);
    if (now > entry.expiresAt) return { ok: false, reason: "download_token_expired" };
    if (entry.downloadCount >= entry.maxDownloads) return { ok: false, reason: "download_limit_reached" };
    entry.downloadCount += 1;
    this._save();
    return { ok: true, entry };
  }

  async getPublicMetrics() {
    return {
      startedAt: this.state.metrics.startedAt,
      demoCalls: this.state.metrics.demoCalls,
      challengesIssued: this.state.metrics.challengesIssued,
      paidApiCalls: this.state.metrics.paidApiCalls,
      paidApiFailedSettlements: this.state.metrics.paidApiFailedSettlements,
      storeOrdersCreated: this.state.metrics.storeOrdersCreated,
      storeOrdersPaid: this.state.metrics.storeOrdersPaid,
      verifiedReceiptsCount: this.state.metrics.verifiedReceipts.length,
    };
  }
}

export class FirestoreStore {
  constructor({ projectId, databaseId }) {
    this.mode = "firestore";
    const appName = `chainpulse-${projectId}`;
    const existing = getApps().find((a) => a.name === appName);
    this.app = existing || initializeApp(
      { credential: applicationDefault(), projectId },
      appName
    );
    this.db = getFirestore(this.app, databaseId);
    this.startedAt = new Date().toISOString();
  }

  _txDocId(chain, txHash) {
    return `${chain.toLowerCase()}_${txHash.toLowerCase()}`;
  }

  async isTxUsed(chain, txHash) {
    const snap = await this.db.collection("used_txs").doc(this._txDocId(chain, txHash)).get();
    return snap.exists;
  }

  async consumeTx(chain, txHash, meta) {
    const ref = this.db.collection("used_txs").doc(this._txDocId(chain, txHash));
    try {
      await ref.create({
        chain: chain.toLowerCase(),
        txHash: txHash.toLowerCase(),
        orderId: String(meta.orderId || ""),
        amountRaw: String(meta.amountRaw || "0"),
        payer: String(meta.payer || ""),
        blockNumber: Number(meta.blockNumber || 0),
        blockTimestamp: Number(meta.blockTimestamp || 0),
        consumedAt: Math.floor(Date.now() / 1000),
      });
      return true;
    } catch (err) {
      if (err?.code === 6 || /ALREADY_EXISTS/i.test(String(err?.message || ""))) {
        return false;
      }
      throw err;
    }
  }

  async isAuthUsed(authKey) {
    const snap = await this.db.collection("used_authorizations").doc(authKey).get();
    return snap.exists;
  }

  async consumeAuth(authKey, meta) {
    const ref = this.db.collection("used_authorizations").doc(authKey);
    try {
      await ref.create({
        authKey,
        route: String(meta.route || ""),
        chain: String(meta.chain || ""),
        transaction: String(meta.transaction || ""),
        consumedAt: Math.floor(Date.now() / 1000),
      });
      return true;
    } catch (err) {
      if (err?.code === 6 || /ALREADY_EXISTS/i.test(String(err?.message || ""))) {
        return false;
      }
      throw err;
    }
  }

  async recordMetric(field, amount = 1) {
    const ref = this.db.collection("metrics").doc("summary");
    await ref.set(
      {
        startedAt: this.startedAt,
        [field]: FieldValue.increment(amount),
        updatedAt: new Date().toISOString(),
      },
      { merge: true }
    );
  }

  async recordReceipt(receipt) {
    const receiptId = `rcpt_${crypto.randomBytes(8).toString("hex")}`;
    await this.db.collection("receipts").doc(receiptId).set({
      receiptId,
      kind: String(receipt.kind || ""),
      route: String(receipt.route || ""),
      orderId: String(receipt.orderId || ""),
      productId: String(receipt.productId || ""),
      chain: String(receipt.chain || ""),
      tokenSymbol: String(receipt.tokenSymbol || ""),
      amountRaw: String(receipt.amountRaw || "0"),
      txHash: String(receipt.txHash || ""),
      payer: String(receipt.payer || ""),
      recordedAt: new Date().toISOString(),
    });
    await this.recordMetric("verifiedReceiptsCount", 1);
  }

  async createOrder({ productId, chain, tokenSymbol, tokenAddress, decimals, baseAmountUsd, expectedAmountRaw, expectedAmountDisplay, payTo, ttlSeconds = 3600 }) {
    const now = Math.floor(Date.now() / 1000);
    const orderId = `ord_${crypto.randomBytes(6).toString("hex")}`;
    const order = {
      orderId,
      productId,
      chain,
      tokenSymbol,
      tokenAddress,
      decimals,
      baseAmountUsd,
      expectedAmountRaw: expectedAmountRaw.toString(),
      expectedAmountDisplay,
      payTo,
      status: "pending",
      createdAt: now,
      expiresAt: now + ttlSeconds,
      txHash: null,
      payer: null,
      downloadToken: null,
      paidAt: null,
    };
    await this.db.collection("orders").doc(orderId).set(order);
    await this.recordMetric("storeOrdersCreated", 1);
    return order;
  }

  async getOrder(orderId) {
    const snap = await this.db.collection("orders").doc(orderId).get();
    return snap.exists ? snap.data() : null;
  }

  async markOrderPaid(orderId, { txHash, payer, amountRaw, blockNumber, blockTimestamp }) {
    const orderRef = this.db.collection("orders").doc(orderId);
    const downloadToken = `dl_${crypto.randomBytes(18).toString("hex")}`;
    const now = Math.floor(Date.now() / 1000);

    const updatedOrder = await this.db.runTransaction(async (tx) => {
      const snap = await tx.get(orderRef);
      if (!snap.exists) return null;
      const order = snap.data();
      if (order.status === "paid") return null;
      const patch = {
        status: "paid",
        txHash: txHash.toLowerCase(),
        payer: payer ? payer.toLowerCase() : "",
        paidAmountRaw: amountRaw.toString(),
        blockNumber: Number(blockNumber),
        blockTimestamp: Number(blockTimestamp),
        paidAt: now,
        downloadToken,
      };
      tx.update(orderRef, patch);
      tx.set(this.db.collection("downloads").doc(downloadToken), {
        token: downloadToken,
        orderId,
        productId: order.productId,
        createdAt: now,
        expiresAt: now + 7 * 86400,
        downloadCount: 0,
        maxDownloads: 10,
      });
      return { ...order, ...patch };
    });

    if (!updatedOrder) return null;
    await this.recordMetric("storeOrdersPaid", 1);
    await this.recordReceipt({
      kind: "store_order",
      orderId,
      productId: updatedOrder.productId,
      chain: updatedOrder.chain,
      tokenSymbol: updatedOrder.tokenSymbol,
      amountRaw: amountRaw.toString(),
      txHash: updatedOrder.txHash,
      payer: updatedOrder.payer,
    });
    return updatedOrder;
  }

  async consumeDownloadToken(token) {
    const ref = this.db.collection("downloads").doc(token);
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return { ok: false, reason: "invalid_download_token" };
      const entry = snap.data();
      const now = Math.floor(Date.now() / 1000);
      if (now > entry.expiresAt) return { ok: false, reason: "download_token_expired" };
      if (entry.downloadCount >= entry.maxDownloads) return { ok: false, reason: "download_limit_reached" };
      const nextCount = Number(entry.downloadCount || 0) + 1;
      tx.update(ref, { downloadCount: nextCount });
      return { ok: true, entry: { ...entry, downloadCount: nextCount } };
    });
  }

  async getPublicMetrics() {
    const snap = await this.db.collection("metrics").doc("summary").get();
    const d = snap.exists ? snap.data() : {};
    return {
      startedAt: d.startedAt || this.startedAt,
      demoCalls: Number(d.demoCalls || 0),
      challengesIssued: Number(d.challengesIssued || 0),
      paidApiCalls: Number(d.paidApiCalls || 0),
      paidApiFailedSettlements: Number(d.paidApiFailedSettlements || 0),
      storeOrdersCreated: Number(d.storeOrdersCreated || 0),
      storeOrdersPaid: Number(d.storeOrdersPaid || 0),
      verifiedReceiptsCount: Number(d.verifiedReceiptsCount || 0),
    };
  }
}

export function createStore({ storeFile, useFirestore, firebaseConfigPath = FIREBASE_CONFIG_FILE } = {}) {
  if (useFirestore !== false) {
    const cfg = readFirebaseConfig(firebaseConfigPath);
    if (cfg) {
      return new FirestoreStore({
        projectId: cfg.projectId,
        databaseId: cfg.firestoreDatabaseId,
      });
    }
  }
  return new AppStore(storeFile);
}
