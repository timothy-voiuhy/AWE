import { browserUrl, SELECTION_LIMIT, selectionTargets } from './model'
import type { SelectionAction } from './registry'
export function builtinActions(native: boolean): SelectionAction[] {
  const command = (id: string): SelectionAction['execute'] => (context, services) => services.command(id, context)
  const resultOnly: SelectionAction['available'] = context => context.items.every(item => !!item.result)
  const trafficOnly: SelectionAction['available'] = context => context.items.every(item => !!item.trafficId)
  return [
    ...(!native ? [{ id: 'open-web', label: 'Open in this browser', group: 'open' as const, order: -10, available: context => !!browserUrl(context.items[0]), execute: command('open-web') } satisfies SelectionAction] : []),
    { id: 'open-awe', label: native ? 'Open in browser' : 'Open in AWE Browser', group: 'open', available: context => !!browserUrl(context.items[0]), execute: command('open-awe') },
    ...(['repeater', 'intruder'] as const).map(id => ({ id, label: `Send to ${id === 'repeater' ? 'Repeater' : 'Intruder'}`, group: 'send' as const, available: trafficOnly, execute: command(id) })),
    { id: 'crawl', label: 'Crawl from here', group: 'send', available: context => !!browserUrl(context.items[0]), execute: command('crawl') },
    { id: 'evidence', label: 'Save evidence', group: 'send', multiple: true, available: trafficOnly, execute: command('evidence') },
    { id: 'collaborator-reference', label: 'Link Collaborator reference…', group: 'send', available: context => !!browserUrl(context.items[0]), execute: command('collaborator-reference') },
    { id: 'service-network', label: 'Add to service network…', group: 'send', multiple: true, available: context => targetLimit(context), execute: command('service-network') },
    { id: 'service-entry-point', label: 'Mark as service entry point…', group: 'send', multiple: true, available: context => context.items.every(item => item.urls.length > 0) && (selectionTargets(context, ['url', 'endpoint']).length <= 100 || 'Choose up to 100 entry points'), execute: command('service-entry-point') },
    { id: 'copy', label: 'Copy selected values', group: 'copy', multiple: true, execute: command('copy') },
    { id: 'tool-picker', label: 'Run tool…', group: 'tools', order: 1000, multiple: true, execute: () => {} },
    { id: 'review', label: context => context.items.every(item => item.result?.reviewed) ? 'Mark as not reviewed' : 'Mark as reviewed', group: 'review', multiple: true, available: resultOnly, execute: command('review') },
    { id: 'remove-result', label: context => context.items.length === 1 ? 'Remove result' : `Remove ${context.items.length} results`, group: 'danger', multiple: true, available: resultOnly, execute: command('remove-result') },
    { id: 'remove-traffic', label: context => context.items.length === 1 ? 'Delete captured request' : `Delete ${context.items.length} captured requests`, group: 'danger', multiple: true, available: trafficOnly, execute: command('remove-traffic') },
  ]
}
export function targetLimit(context: Parameters<NonNullable<SelectionAction['available']>>[0], kinds?: readonly string[]) {
  return selectionTargets(context, kinds).length <= SELECTION_LIMIT || `Selection expands to more than ${SELECTION_LIMIT} targets`
}
