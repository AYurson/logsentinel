import { SlidersHorizontal } from 'lucide-react';
import { RiskDomainBadge, SeverityBadge, StageBadge } from '../../components/soc/Badges';
import { cx, formatCount } from '../../lib/format';
import type { Platform, Rule, RuleType } from '../../types/api';

export const RULE_TYPE_LABELS: Record<RuleType, string> = {
  single: '单条命中',
  threshold: '阈值聚合',
  sequence: '时序前置',
  correlation: '跨源关联',
};

export function PlatformTag({ platform }: { platform: Platform }) {
  if (platform === 'android') {
    return (
      <span
        className="inline-flex items-center whitespace-nowrap rounded border border-dashed border-line-strong px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted"
        title="二期 Android 契约规则：仅需 logcat 解析器即可走通完整管道"
      >
        Android
      </span>
    );
  }
  return (
    <span className="chip" title="Linux 主机日志规则">
      Linux
    </span>
  );
}

export function ToggleSwitch({
  checked,
  disabled = false,
  label,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={(event) => {
        event.stopPropagation();
        onChange();
      }}
      className={cx(
        'relative inline-flex h-4 w-7 shrink-0 items-center rounded-full border transition-colors',
        checked ? 'border-baseline/50 bg-baseline/20' : 'border-line-strong bg-surface-raised',
        disabled && 'cursor-not-allowed opacity-60',
      )}
    >
      <span
        aria-hidden="true"
        className={cx(
          'absolute h-2.5 w-2.5 rounded-full transition-all',
          checked ? 'left-[14px] bg-baseline' : 'left-[2px] bg-ink-faint',
        )}
      />
    </button>
  );
}

export interface RuleRowProps {
  rule: Rule;
  pending: boolean;
  selected: boolean;
  onToggle: (rule: Rule) => void;
  onOpen: (ruleId: string) => void;
}

export function RuleRow({ rule, pending, selected, onToggle, onOpen }: RuleRowProps) {
  const hitCount = rule.hit_count ?? 0;
  return (
    <tr
      onClick={() => onOpen(rule.rule_id)}
      className={cx(
        'cursor-pointer transition-colors',
        selected ? 'bg-surface-raised/70 row-selected dark:bg-info/[.18]' : 'hover:bg-surface-raised/40 dark:hover:bg-white/[.06]',
      )}
    >
      <td className="mono table-cell-nowrap text-[12px] text-ink">{rule.rule_id}</td>
      <td className="table-cell">
        <span
          className={cx('line-clamp-2 text-[12px] leading-snug', rule.enabled ? 'text-ink' : 'text-ink-muted')}
          title={rule.name}
        >
          {rule.name}
        </span>
      </td>
      <td className="table-cell-nowrap">
        <PlatformTag platform={rule.platform} />
      </td>
      <td className="table-cell-nowrap">
        <RiskDomainBadge riskDomain={rule.risk_domain} />
      </td>
      <td className="table-cell-nowrap">
        <SeverityBadge severity={rule.severity} />
      </td>
      <td className="table-cell-nowrap text-[12px] text-ink-muted" title={`rule_type: ${rule.rule_type}`}>
        {RULE_TYPE_LABELS[rule.rule_type] ?? rule.rule_type}
      </td>
      <td className="table-cell-nowrap">
        <StageBadge stage={rule.stage} />
      </td>
      <td className="table-cell-nowrap text-right">
        {hitCount > 0 ? (
          <span
            className="mono inline-flex items-center rounded border border-line-strong bg-surface-raised px-1.5 py-0.5 text-[11px] font-medium leading-none text-ink"
            title={`累计命中 ${formatCount(hitCount)} 次`}
          >
            {formatCount(hitCount)}
          </span>
        ) : (
          <span className="mono text-[11px] text-ink-faint" title="暂无命中">
            0
          </span>
        )}
      </td>
      <td className="table-cell-nowrap">
        <ToggleSwitch
          checked={rule.enabled}
          disabled={pending}
          label={`${rule.enabled ? '停用' : '启用'}规则 ${rule.rule_id}`}
          onChange={() => onToggle(rule)}
        />
      </td>
      <td className="table-cell-nowrap text-right">
        <button
          type="button"
          onClick={(event) => {
            event.stopPropagation();
            onOpen(rule.rule_id);
          }}
          className="btn px-2 py-1 text-[11px]"
        >
          <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
          调参
        </button>
      </td>
    </tr>
  );
}
