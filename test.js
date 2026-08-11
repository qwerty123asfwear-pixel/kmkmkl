document.querySelectorAll('*').forEach(el => {
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) < 0.1) {
    el.style.setProperty('display', 'revert', 'important');
    el.style.setProperty('visibility', 'visible', 'important');
    el.style.setProperty('opacity', '1', 'important');
    // Optional: Add a border so you can spot them easily
    el.style.outline = '2px dashed red';
  }
});
