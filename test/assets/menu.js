const menuItems = [
  { href: "index.html", label: "Home" },
  { href: "about.html", label: "About" },
  { href: "gallery.html", label: "Gallery" },
];

function currentPage() {
  const path = window.location.pathname;
  const file = path.substring(path.lastIndexOf("/") + 1);
  return file || "index.html";
}

function buildMenu() {
  const mount = document.getElementById("site-menu");
  if (!mount) return;

  const wrapper = document.createElement("div");
  wrapper.className = "menu-wrapper";

  const brand = document.createElement("a");
  brand.href = "index.html";
  brand.className = "brand";
  brand.textContent = "Sample Site";
  wrapper.appendChild(brand);

  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "menu-toggle";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", "menu-links");
  toggle.textContent = "Menu";
  wrapper.appendChild(toggle);

  const links = document.createElement("ul");
  links.className = "menu-links";
  links.id = "menu-links";

  const active = currentPage();
  menuItems.forEach((item) => {
    const li = document.createElement("li");
    const link = document.createElement("a");
    link.href = item.href;
    link.textContent = item.label;
    if (item.href === active) {
      link.classList.add("active");
      link.setAttribute("aria-current", "page");
    }
    li.appendChild(link);
    links.appendChild(li);
  });

  wrapper.appendChild(links);
  mount.appendChild(wrapper);

  toggle.addEventListener("click", () => {
    const open = wrapper.classList.toggle("menu-open");
    toggle.setAttribute("aria-expanded", String(open));
  });
}

document.addEventListener("DOMContentLoaded", buildMenu);
