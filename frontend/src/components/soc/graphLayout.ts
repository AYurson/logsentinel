import type { GraphNode, GraphNodeCategory } from '../../types/api';

const KILL_CHAIN_COLUMNS: readonly (readonly GraphNodeCategory[])[] = [
  ['ip'],
  ['user'],
  ['process'],
  ['file', 'device'],
];

export interface LayeredPosition {
  x: number;
  y: number;
  isRightmost: boolean;
}

/**
 * 计算左 → 右 4 列层次化攻击链坐标。
 * 纵轴按最大列节点数动态撑开（每节点至少 ~70px 垂直空间），避免密集文件列拥挤重叠或裁剪。
 */
export function computeLayeredPositions(nodes: GraphNode[]): Map<string, LayeredPosition> {
  const buckets: GraphNode[][] = [];
  for (const cats of KILL_CHAIN_COLUMNS) {
    const group = nodes
      .filter((n) => cats.includes(n.category))
      .sort((a, b) => b.value - a.value || a.name.localeCompare(b.name));
    if (group.length > 0) buckets.push(group);
  }
  const placedIds = new Set(buckets.flat().map((n) => n.id));
  const leftovers = nodes.filter((n) => !placedIds.has(n.id));
  if (leftovers.length > 0) buckets.push(leftovers);

  const positions = new Map<string, LayeredPosition>();
  const colCount = buckets.length;
  const maxColCount = buckets.reduce((max, group) => Math.max(max, group.length), 1);

  const xSpan = 560;
  const ySpan = Math.max(300, (maxColCount - 1) * 74);
  const yCenter = ySpan / 2;

  buckets.forEach((group, colIdx) => {
    const x = colCount === 1 ? xSpan / 2 : (colIdx / (colCount - 1)) * xSpan;
    const isRightmost = colIdx === colCount - 1 && colCount > 1;
    const count = group.length;

    group.forEach((node, rowIdx) => {
      let y: number;
      if (count === 1) {
        y = yCenter;
      } else if (count === 2 && maxColCount <= 2) {
        y = rowIdx === 0 ? ySpan * 0.15 : ySpan * 0.85;
      } else if (count === 2) {
        y = rowIdx === 0 ? ySpan * 0.28 : ySpan * 0.72;
      } else {
        y = (rowIdx / (count - 1)) * ySpan;
      }
      positions.set(node.id, { x: Math.round(x), y: Math.round(y), isRightmost });
    });
  });

  return positions;
}
