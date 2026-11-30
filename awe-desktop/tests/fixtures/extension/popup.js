chrome.tabs.query({active:true,currentWindow:true}, tabs => {
  document.getElementById('target').textContent = tabs[0]?.url || 'No active tab'
  document.getElementById('mark').onclick = () => chrome.scripting.executeScript({target:{tabId:tabs[0].id},func:() => { document.documentElement.dataset.aweExtensionPopup = 'worked' }})
})
