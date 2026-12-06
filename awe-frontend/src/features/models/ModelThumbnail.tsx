import type { ModelSummary } from './client'
export function ModelThumbnail({ model }: { model: ModelSummary }) {
  const elements = model.preview || []
  if (!elements.length) return <div className="model-thumbnail model-thumbnail-empty" aria-hidden="true">◇</div>
  const minX = Math.min(...elements.map(item => item.x)), minY = Math.min(...elements.map(item => item.y))
  const maxX = Math.max(...elements.map(item => item.x + item.width)), maxY = Math.max(...elements.map(item => item.y + item.height))
  return <svg className="model-thumbnail" aria-hidden="true" viewBox={`${minX - 24} ${minY - 24} ${Math.max(160, maxX - minX + 48)} ${Math.max(100, maxY - minY + 48)}`}>
    {elements.map(item => item.type === 'text' ? <text key={item.id} x={item.x} y={item.y + Math.min(20, item.height)} fontSize={Math.min(20, item.height)} fill="#cbd5e1">{item.text?.slice(0, 50)}</text> : item.type === 'arrow' || item.type === 'line' ? <line key={item.id} x1={item.x} y1={item.y} x2={item.x + item.width} y2={item.y + item.height} stroke="#889db6" strokeWidth="2" /> : item.type === 'ellipse' ? <ellipse key={item.id} cx={item.x + item.width / 2} cy={item.y + item.height / 2} rx={item.width / 2} ry={item.height / 2} fill="#223449" stroke="#8eb9ff" strokeWidth="2" /> : <rect key={item.id} x={item.x} y={item.y} width={item.width} height={item.height} rx={item.type === 'frame' ? 0 : 10} fill={item.type === 'frame' ? 'none' : '#223449'} stroke={item.type === 'frame' ? '#6b7e91' : '#8eb9ff'} strokeWidth="2" strokeDasharray={item.type === 'frame' ? '8 6' : undefined} />)}
  </svg>
}
