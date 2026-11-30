document.documentElement.dataset.aweExtension = 'injected'
chrome.runtime.sendMessage({probe:true}, reply => {
  if (reply?.installed) document.documentElement.dataset.aweExtensionBackground = 'ready'
})
