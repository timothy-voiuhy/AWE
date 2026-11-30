chrome.runtime.onInstalled.addListener(() => {
  console.log('AWE fixture installed event')
  chrome.storage.local.set({installed:true})
  chrome.action.setBadgeText({text:'OK'})
  chrome.contextMenus.create({id:'fixture-menu',title:'AWE fixture context action',contexts:['page']})
})
chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message.probe) { chrome.storage.local.get(['installed'], respond); return true }
})
console.log('AWE fixture worker boot', typeof chrome.action)
