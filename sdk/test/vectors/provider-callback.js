(function () {
var msg = {"secret":"SECRET","session":"SESSION","type":"privasys:sign-in-release"}, opener = window.opener, over = false;
document.getElementById('close').onclick = function () { window.close(); };
function end(ok) {
  if (over) return;
  over = true;
  if (opener) opener.postMessage(ok ? {type:'privasys:social-complete'} : {type:'privasys:social-error', error:'Sign-in did not finish'}, '*');
  document.getElementById(ok ? 'done' : 'failed').hidden = false;
  document.getElementById('wait').hidden = true;
  if (ok) window.close();
}
if (!opener) return end(false);
window.addEventListener('message', function (e) {
  if (e.origin === location.origin && e.data && e.data.type === 'privasys:sign-in-released' && e.data.session === msg.session) end(e.data.ok === true);
});
var to = [opener];
try { for (var i = 0; i < opener.length; i++) to.push(opener[i]); } catch (e) {}
to.forEach(function (f) { try { f.postMessage(msg, location.origin); } catch (e) {} });
setTimeout(function () { end(false); }, 10000);
})();
