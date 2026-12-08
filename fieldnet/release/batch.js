import { DeskError, exact, insist, timestamp } from '../contract.js';
import { acceptReceipt } from './rollout.js';
import { readControl } from './store.js';

export function collect(db, input, now) {
  exact(input, ['receipts'], '网关回执批次');
  timestamp(now);
  insist(Array.isArray(input.receipts) && input.receipts.length > 0 && input.receipts.length <= 64,
    'input', '回执批次需 1 至 64 份');
  insist(now >= readControl(db).last_time, 'clock_backwards', '接收时间早于最近业务记录');
  const accepted = [];
  const rejected = [];
  for (const [index, receipt] of input.receipts.entries()) {
    try {
      const result = acceptReceipt(db, receipt, now);
      accepted.push({ index, gateway: receipt.body.gateway, ...result });
    } catch (error) {
      if (!(error instanceof DeskError)) throw error;
      rejected.push({ index, code: error.code, message: error.message });
    }
  }
  return { accepted, rejected };
}
