const menu = document.querySelector('#menu');
const nav = document.querySelector('#nav');
function setMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
  nav.classList.toggle('open', open);
}
document.addEventListener('click', event => {
  setMenu(menu.contains(event.target) && !nav.classList.contains('open'));
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && nav.classList.contains('open')) {
    setMenu(false);
    menu.focus();
  }
});

const more = document.querySelector('.more');
more?.addEventListener('click', () => {
  const section = document.getElementById('more-services');
  section.hidden = !section.hidden;
  more.setAttribute('aria-expanded', String(!section.hidden));
  more.firstChild.textContent = section.hidden ? 'View all services ' : 'Show fewer ';
});
document.querySelectorAll('[data-open]').forEach(button => {
  const dialog = document.getElementById(button.dataset.open);
  button.addEventListener('click', () => dialog.showModal());
  dialog.addEventListener('click', event => {
    if (event.target === dialog && !dialog.matches(':hover')) dialog.close();
  });
});

document.querySelectorAll('[data-reveal]').forEach(button => {
  const field = document.getElementById(button.dataset.reveal) || button.parentElement.querySelector('input');
  button.addEventListener('click', () => {
    const visible = field.type === 'password';
    field.type = visible ? 'text' : 'password';
    button.setAttribute('aria-pressed', String(visible));
    button.querySelector('use').setAttribute('href', '/static/icons.svg#' + (visible ? 'eye-off' : 'eye'));
  });
});

// Keep calculated amounts consistent with the PKR format used in the statements.
const rupeeFormat = new Intl.NumberFormat('en-PK', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
function formatPKR(amount) {
  return 'PKR ' + rupeeFormat.format(amount);
}

function amountInWords(number) {
  const units = ['zero','one','two','three','four','five','six','seven','eight','nine','ten',
    'eleven','twelve','thirteen','fourteen','fifteen','sixteen','seventeen','eighteen','nineteen'];
  const tens = ['','','twenty','thirty','forty','fifty','sixty','seventy','eighty','ninety'];
  function spell(n) {
    if (n < 20) return units[n];
    if (n < 100) return tens[Math.floor(n / 10)] + (n % 10 ? ' ' + units[n % 10] : '');
    for (const [value, name] of [[10000000,'crore'],[100000,'lakh'],[1000,'thousand'],[100,'hundred']]) {
      if (n >= value) {
        const remainder = n % value;
        return spell(Math.floor(n / value)) + ' ' + name + (remainder ? ' ' + spell(remainder) : '');
      }
    }
  }
  const words = spell(number);
  return words[0].toUpperCase() + words.slice(1) + ' Pakistani rupee' + (number === 1 ? '' : 's');
}

const amountField = document.querySelector('input#amount');
amountField?.addEventListener('input', () => {
  const amount = amountField.valueAsNumber;
  const words = document.querySelector('#amount-words, #amount_words, #amount-in-words');
  const error = document.querySelector('#amount-error, #amount_error');
  if (error) error.textContent = amountField.validity.rangeOverflow
    ? 'The maximum amount is ' + formatPKR(Number(amountField.max)) + '.' : '';
  if (words) words.textContent = amountField.validity.valid && Number.isSafeInteger(amount)
    ? amountInWords(amount) : '';
  if (amountField.dataset.rate) {
    const principal = amountField.validity.valid ? amount : 0;
    const rate = Number(amountField.dataset.rate) / 1200;
    const months = Number(amountField.dataset.months);
    const instalment = principal * rate / (1 - Math.pow(1 + rate, -months));
    const total = instalment * months;
    document.getElementById('emi').textContent = formatPKR(instalment);
    document.getElementById('interest').textContent = formatPKR(total - principal);
    document.getElementById('total').textContent = formatPKR(total);
  }
});
