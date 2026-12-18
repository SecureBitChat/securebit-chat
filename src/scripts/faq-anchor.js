// Follow direct links to documentation questions, including same-page navigation.
function revealQuestion() {
    const question = document.getElementById(location.hash.slice(1));
    if (question?.matches('.faq details')) question.open = true;
}
window.addEventListener('hashchange', revealQuestion);
revealQuestion();
