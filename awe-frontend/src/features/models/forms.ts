import type { ModelInput } from './client'
export const withScene = (values: Pick<ModelInput, 'title' | 'folder'>, scene: ModelInput['scene']): ModelInput => ({ title: values.title, folder: values.folder, description: '', tags: [], pinned: false, is_template: false, scene })
