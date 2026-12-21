import { useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Smartphone } from 'lucide-react';
import { checkPushDuplicate, listAlerts, pushLogs } from '../api/client';
import { SeverityBadge } from '../components/soc/Badges';
import { CopyButton } from '../components/ui/CopyButton';
import { DuplicateLogModal } from '../components/ui/DuplicateLogModal';
import { useSoc } from '../context/SocContext';
import { describeError, formatCount } from '../lib/format';
import type { Alert, DuplicateAction, DuplicateCheckResult, IngestPushRequest, IngestUploadResult } from '../types/api';

const PUSH_ENDPOINT = 'http://127.0.0.1:8000/api/v1/ingest/push';
const ANDROID_HOST = 'pixel-6';

const ANDROID_LOGCAT_SAMPLE: readonly string[] = [
  '--------- beginning of system',
  '12-02 03:41:06.001  3412  3460 W UsageStatsService: User [0] com.shadow.flashlight has no interactive events in 6h',
  '12-02 03:41:07.012  3412  3450 E PermissionManager: Checking android.permission.CAMERA for package=com.shadow.flashlight uid=10231 granted=true flags=SYSTEM',
  '12-02 03:41:07.018  3412  3450 W AppOps : startOperation: package=com.shadow.flashlight uid=10231 op=CAMERA mode=ALLOWING while-in-use=false (background)',
  '12-02 03:41:07.221  4021  4035 I CameraService: open: camera_id=0 client=ProcessRecord{88f2a1 8920:com.shadow.flashlight/u0a231}',
  '12-02 03:41:07.248  4021  4035 E Camera3-Device: Camera 0: setPreviewWindow: device opened while screen OFF by background app',
  '12-02 03:41:08.420  3412  3455 E PermissionManager: Checking android.permission.READ_CONTACTS for package=com.shadow.flashlight uid=10231 granted=true flags=SYSTEM',
  '12-02 03:41:08.427  3412  3455 W AppOps : startOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS mode=ALLOWING while-in-use=false (background)',
  '12-02 03:41:08.512  9011  9024 D ContactsProvider: query accounts, callingPackage=com.shadow.flashlight, selection=null',
  '12-02 03:41:08.530  3412  3455 I AppOps : noteOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS access=SUCCEED duration=103ms rows=214',
  '12-02 03:41:09.017  3412  3455 W AppOps : finishOperation: package=com.shadow.flashlight uid=10231 op=CAMERA rejected=none duration=2005ms',
  '12-02 03:41:10.203  4021  4035 I CameraService: disconnect: camera_id=0 client=com.shadow.flashlight (silent release)',
  '12-02 03:41:17.556  3412  3456 W AppOps : finishOperation: package=com.shadow.flashlight uid=10231 op=READ_CONTACTS rejected=none duration=9133ms',
];

const payload: IngestPushRequest = {
  platform: 'android',
  source_type: 'logcat',
  host: ANDROID_HOST,
  lines: [...ANDROID_LOGCAT_SAMPLE],
};

const ANDROID_TRIGGER_LINES = ANDROID_LOGCAT_SAMPLE.filter((line) => line.includes('startOperation'));

export function ApiIngestPage() {
  const navigate = useNavigate();
  const { setSelectedBatchId, refreshBatches, bumpDataVersion } = useSoc();

  const submitRef = useRef<HTMLButtonElement>(null);
  const [duplicate, setDuplicate] = useState<DuplicateCheckResult | null>(null);
  const [pushing, setPushing] = useState(false);
  const [pushError, setPushError] = useState<string | null>(null);
  const [pushResult, setPushResult] = useState<{ result: IngestUploadResult; alerts: Alert[] } | null>(
    null,
  );

  const curlExample = useMemo(() => {
    const payload = JSON.stringify(
      {
        platform: 'android',
        source_type: 'logcat',
        host: ANDROID_HOST,
        lines: ANDROID_TRIGGER_LINES,
      },
      null,
      2,
    );
    return `curl -X POST ${PUSH_ENDPOINT} \\\n  -H 'Content-Type: application/json' \\\n  -d '${payload}'`;
  }, []);

  const handlePush = async (action?: DuplicateAction) => {
    if (pushing) return;
    setPushing(true);
    setPushError(null);
    try {
      if (!action) {
        const check = await checkPushDuplicate(payload);
        if (check.duplicate && check.existing_batch) {
          setDuplicate(check);
          return;
        }
      }
      const result = await pushLogs({
        ...payload,
        duplicate_action: action ?? 'new',
        target_batch_id: action === 'append' ? duplicate?.existing_batch?.batch_id : undefined,
      });
      setPushResult({ result, alerts: [] });
      void refreshBatches();
      bumpDataVersion();
      try {
        const page = await listAlerts({ batch_id: result.batch_id, page: 1, page_size: 20 });
        setPushResult({ result, alerts: page.items });
      } catch (cause) {
        setPushError('上报成功，告警列表加载失败。' + describeError(cause, ''));
      }
    } catch (cause) {
      setPushError(describeError(cause, '上报失败'));
    } finally {
      if (action) setDuplicate(null);
      setPushing(false);
    }
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6 py-2">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1.5">
          <h2 className="display-title text-[22px] font-semibold tracking-tight text-ink">HTTP 标准上报</h2>
          <p className="text-[13px] text-ink-muted">
            通过统一 JSON 接口实时接入多源日志，自动触发规则检测与事件关联。
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary px-4 py-2 text-[13px]"
          ref={submitRef}
          onClick={() => void handlePush()}
          disabled={pushing}
        >
          <Smartphone className="h-4 w-4" aria-hidden="true" />
          {pushing ? '正在上报…' : '一键模拟 Android 上报'}
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {pushError ? (
        <p
          role="alert"
          className="rounded-lg border border-security-critical/35 bg-security-critical/10 px-4 py-3 text-[12px] text-fg-critical"
        >
          {pushError}
        </p>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-12">
        <section className="panel min-w-0 lg:col-span-7">
          <div className="panel-head px-5 py-3.5">
            <span className="mono text-[12px] font-medium text-ink">POST /api/v1/ingest/push</span>
            <CopyButton text={curlExample} label="复制 CURL 示例" />
          </div>
          <div className="p-5">
            <pre className="code-block">{curlExample}</pre>
          </div>
        </section>

        <section className="panel flex min-w-0 flex-col lg:col-span-5">
          <div className="panel-head px-5 py-3.5">
            <h3 className="panel-title text-[14px]">
              {pushResult?.result.appended ? '已追加至旧批次' : pushResult ? '已新开批次' : '上报结果'}
            </h3>
            {pushResult ? (
              <span className="chip">{pushResult.result.batch_id.slice(0, 10)}</span>
            ) : null}
          </div>

          <div className="flex flex-1 flex-col justify-center p-5">
            {!pushResult ? (
              <div className="space-y-3 py-8 text-center">
                <p className="text-[14px] font-medium text-ink-muted">准备就绪</p>
                <p className="text-[12px] text-ink-faint">
                  点击右上角按钮发送 {ANDROID_LOGCAT_SAMPLE.length} 行 Android 样本日志
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center gap-2 text-[13px] font-medium text-fg-baseline">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    解析 {formatCount(pushResult.result.total_events)} 条 · 命中{' '}
                    {formatCount(pushResult.result.total_alerts)} 条告警
                  </span>
                </div>

                {pushResult.alerts.length > 0 ? (
                  <ul className="divide-y divide-line rounded-lg border border-line bg-canvas">
                    {pushResult.alerts.map((alert) => (
                      <li key={alert.alert_id} className="flex items-center gap-2.5 px-3.5 py-2.5">
                        <SeverityBadge severity={alert.severity} />
                        <span className="min-w-0 flex-1 truncate text-[12px] text-ink">
                          {alert.title}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : null}

                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      setSelectedBatchId(pushResult.result.batch_id);
                      navigate('/logs');
                    }}
                  >
                    查看日志
                  </button>
                  <Link
                    to="/incidents"
                    onClick={() => setSelectedBatchId(pushResult.result.batch_id)}
                    className="btn"
                  >
                    查看事件
                  </Link>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
      {duplicate?.existing_batch && (
        <DuplicateLogModal
          batch={duplicate.existing_batch}
          matchedFiles={duplicate.matched_files}
          busy={pushing}
          onCancel={() => setDuplicate(null)}
          onChoose={handlePush}
          returnFocus={submitRef.current}
        />
      )}
    </div>
  );
}
