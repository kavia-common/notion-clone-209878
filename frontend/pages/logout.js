import { useEffect, useContext } from "react";
import { useRouter } from "next/router";
import cookies from "next-cookies";

import { UserDispatchContext } from "../context/UserContext";

const LogoutPage = () => {
  const router = useRouter();
  const dispatch = useContext(UserDispatchContext);

  useEffect(() => {
    const logoutOnServer = async () => {
      try {
        await fetch(`${process.env.NEXT_PUBLIC_API}/api/auth/logout`, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
        });
      } catch (err) {
        console.log(err);
      } finally {
        dispatch({ type: "LOGOUT" });
        router.push("/login");
      }
    };
    logoutOnServer();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return null;
};

export const getServerSideProps = async (context) => {
  const { token } = cookies(context);
  const res = context.res;

  if (!token) {
    res.writeHead(302, { Location: `/login` });
    res.end();
  }

  return { props: {} };
};

export default LogoutPage;
