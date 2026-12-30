const feedback = document.querySelector('#feedback');
if (navigator.clipboard) {
  for (const button of document.querySelectorAll('button[data-copy]')) {
    const source = document.getElementById(button.dataset.copy);
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        button.textContent = 'Copied';
        feedback.textContent = 'Command copied.';
        setTimeout(() => (button.textContent = 'Copy'), 2000);
      } catch {
        // The browser refused: leave the text selected, ready for a manual copy.
        getSelection().selectAllChildren(source);
        feedback.textContent = 'Could not copy. The command is selected: copy it yourself.';
      }
    });
  }
}
