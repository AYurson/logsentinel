import { AttackTimeline } from '../../components/soc/AttackTimeline';
import { IncidentGraphView } from '../../components/soc/IncidentGraphView';
import type { AttackChainStep, GraphNode, IncidentDetail, IncidentGraph } from '../../types/api';

const GRAPH_HEIGHT = 'clamp(360px, 46vh, 520px)';

export interface ChainGraphSectionProps {
  detail: IncidentDetail;
  graph: IncidentGraph | null;
  graphLoading: boolean;
  graphError: string | null;
  activeAlertId: string | null;
  selectedNodeId: string | null;
  onSelectStep: (step: AttackChainStep) => void;
  onSelectNode: (node: GraphNode | null) => void;
}

export function ChainGraphSection({
  detail,
  graph,
  graphLoading,
  graphError,
  activeAlertId,
  selectedNodeId,
  onSelectStep,
  onSelectNode,
}: ChainGraphSectionProps) {
  return (
    <div className="grid gap-4 2xl:grid-cols-12">
      <section
        className="panel flex min-w-0 flex-col 2xl:order-2 2xl:col-span-7"
        aria-label="主体-资源关系图谱"
      >
        <div className="panel-head">
          <div className="min-w-0">
            <h3 className="panel-title">主体-资源关系图谱</h3>
            <p className="panel-note">左 → 右展示 IP / 账号 / 进程 / 敏感资产关联路径</p>
          </div>
          <span className="chip shrink-0">
            {graph ? `${graph.nodes.length} 节点 · ${graph.links.length} 关系` : '—'}
          </span>
        </div>
        {graphError ? (
          <p role="alert" className="border-b border-line px-4 py-2 text-[11px] text-fg-critical">
            图谱加载失败：{graphError}
          </p>
        ) : null}
        <IncidentGraphView
          graph={graph}
          loading={graphLoading}
          selectedNodeId={selectedNodeId}
          onSelectNode={onSelectNode}
          height={GRAPH_HEIGHT}
        />
      </section>

      <section
        className="panel flex min-w-0 flex-col 2xl:order-1 2xl:col-span-5"
        aria-label="跨日志攻击链时间线"
      >
        <div className="panel-head">
          <div className="min-w-0">
            <h3 className="panel-title">跨日志攻击链时间线</h3>
            <p className="panel-note">点击任一步骤，下方证据区立即聚焦对应原始日志</p>
          </div>
          <span className="chip shrink-0">{detail.timeline.length} 步</span>
        </div>
        <div className="max-h-[420px] min-h-0 overflow-y-auto px-2 py-2 2xl:max-h-[580px] 2xl:flex-1">
          <AttackTimeline
            steps={detail.timeline}
            activeAlertId={activeAlertId}
            onSelectAlert={onSelectStep}
          />
        </div>
      </section>
    </div>
  );
}
