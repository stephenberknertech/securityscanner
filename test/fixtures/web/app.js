const sessionToken = Math.random().toString(36).slice(2);

function showProfile(user) {
  document.getElementById('profile').innerHTML = '<b>' + user.bio + '</b>';
  document.write('<div>' + user.name + '</div>');
}

function runSnippet(code) {
  eval(code);
}

function deploy(branch) {
  const { exec } = require('child_process');
  exec(`git checkout ${branch} && ./deploy.sh`);
}

fetch('/api/data', {
  headers: { 'Access-Control-Allow-Origin': '*' },
});
